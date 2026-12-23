STACK ?=
NAME ?=
OUTPUT ?=

.PHONY: need-stack help up preview destroy init client clients rotate remove sync check stacks

help:
	@echo "make up STACK=canada          initialize peers and deploy infrastructure"
	@echo "make preview STACK=canada     preview infrastructure (initialize peers first)"
	@echo "make destroy STACK=canada     destroy infrastructure; keep peer store"
	@echo "make init STACK=canada        import existing peers once"
	@echo "make client STACK=canada NAME=my-phone [PSK=1] [OUTPUT=phone.conf]"
	@echo "make clients STACK=canada     list configured clients"
	@echo "make rotate STACK=canada NAME=my-phone    replace a client's keys"
	@echo "make remove STACK=canada NAME=my-phone    revoke a client"
	@echo "make sync STACK=canada        refresh running gateway"
	@echo "make check                    type-check and run tests"
	@echo "make stacks                   list stacks"

need-stack:
	@test -n "$(STACK)" || { echo "STACK is required, e.g. make $(MAKECMDGOALS) STACK=canada"; exit 1; }

up: init
	pulumi up -f --refresh -s $(STACK)

preview: need-stack
	pulumi preview --refresh -s $(STACK)

destroy: need-stack
	pulumi destroy -s $(STACK)

init: need-stack
	node clients.js init --stack "$(STACK)"

client rotate remove: need-stack
	@test -n "$(NAME)" || { echo "NAME is required, e.g. make $@ STACK=$(STACK) NAME=my-phone"; exit 1; }
	@node clients.js $(if $(filter client,$@),add,$@) "$(NAME)" --stack "$(STACK)" $(if $(PSK),--psk) $(if $(OUTPUT),--output "$(OUTPUT)")

clients sync: need-stack
	node clients.js $(if $(filter clients,$@),list,$@) --stack "$(STACK)"

check:
	npx tsc --noEmit
	node --test clients.test.js
	python3 -m unittest test_sync_peers.py

stacks:
	pulumi stack ls
