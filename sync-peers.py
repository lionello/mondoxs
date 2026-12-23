#!/usr/bin/env python3
"""Reconcile the local WireGuard interface from the regional peer store."""
import base64
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import tempfile

CONFIG = pathlib.Path('/etc/wireguard')


def aws(region, *args):
    return json.loads(subprocess.check_output(['aws', '--region', region, *args, '--output', 'json']))


def key(value):
    if not isinstance(value, str) or len(value) != 44 or len(base64.b64decode(value, validate=True)) != 32:
        raise ValueError('Invalid WireGuard key')
    return value


def render(settings, private_key, parameters, interface):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", interface):
        raise ValueError("Invalid egress interface")
    server = ipaddress.ip_interface(settings['address'])
    seen_keys = set()
    seen_ips = set()
    lines = [
        '[Interface]', 'ListenPort = {}'.format(settings['port']),
        'PrivateKey = {}'.format(key(private_key)), 'Address = {}'.format(server),
        'PostUp = iptables -A FORWARD -i %i -d 169.254.0.0/16 -j DROP ; iptables -A FORWARD -i {} -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT ; iptables -A FORWARD -i %i -o {} -j ACCEPT ; iptables -t nat -A POSTROUTING -o {} -j MASQUERADE'.format(interface, interface, interface),
        'PostDown = iptables -D FORWARD -i %i -d 169.254.0.0/16 -j DROP ; iptables -D FORWARD -i {} -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT ; iptables -D FORWARD -i %i -o {} -j ACCEPT ; iptables -t nat -D POSTROUTING -o {} -j MASQUERADE'.format(interface, interface, interface),
    ]
    for parameter in sorted(parameters, key=lambda p: p['Name']):
        peer = json.loads(parameter['Value'])
        address = ipaddress.ip_interface(peer['allowedIPs'])
        public_key = key(peer['publicKey'])
        if (address.version != 4 or address.network.prefixlen != 32 or
                address.ip not in server.network or address.ip in (server.ip, server.network.network_address, server.network.broadcast_address) or
                parameter['Name'] != settings['peerPath'] + '/' + str(address.ip) or
                address.ip in seen_ips or public_key in seen_keys):
            raise ValueError('Invalid or duplicate peer address/key')
        seen_ips.add(address.ip)
        seen_keys.add(public_key)
        lines.extend(['', '[Peer]', 'PublicKey = ' + public_key, 'AllowedIPs = ' + str(address)])
        if peer.get('presharedKey'):
            lines.append('PresharedKey = ' + key(peer['presharedKey']))
    return '\n'.join(lines) + '\n'


def main():
    os.umask(0o077)
    settings = json.loads((CONFIG / 'mondoxs.json').read_text())
    region = settings['region']
    # A missing marker is an incomplete migration, not an empty peer list.
    aws(region, 'ssm', 'get-parameter', '--name', settings['peerPath'] + '-initialized')
    parameters = aws(region, 'ssm', 'get-parameters-by-path', '--path', settings['peerPath'], '--with-decryption')['Parameters']
    private_key = aws(region, 'secretsmanager', 'get-secret-value', '--secret-id', settings['secretId'])['SecretString']
    default_route = subprocess.check_output(['ip', '-4', 'route', 'show', 'default'], universal_newlines=True).split()
    interface = default_route[default_route.index('dev') + 1]
    configuration = render(settings, private_key, parameters, interface)
    target = CONFIG / 'wg0.conf'
    with tempfile.TemporaryDirectory(dir=str(CONFIG)) as temp_dir:
        candidate = pathlib.Path(temp_dir) / 'wg0.conf'
        candidate.write_text(configuration)
        active = subprocess.call(['wg', 'show', 'wg0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
        if active:
            with (pathlib.Path(temp_dir) / 'kernel.conf').open('wb') as stripped:
                subprocess.run(['wg-quick', 'strip', str(candidate)], stdout=stripped, stderr=subprocess.DEVNULL, check=True)
            subprocess.run(['wg', 'syncconf', 'wg0', str(pathlib.Path(temp_dir) / 'kernel.conf')], stderr=subprocess.DEVNULL, check=True)
        os.replace(str(candidate), str(target))
        if not active:
            subprocess.run(['systemctl', 'start', 'wg-quick@wg0.service'], check=True)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Never log configuration contents or key material.
        raise SystemExit('WireGuard synchronization failed; will retry on the next timer run')
