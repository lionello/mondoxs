STACK ?=
NAME ?=

.PHONY: need-stack help up preview destroy client check stacks

help:
	@echo "make up STACK=canada          pulumi up -f --refresh"
	@echo "make preview STACK=canada     pulumi preview --refresh"
	@echo "make destroy STACK=canada     pulumi destroy"
	@echo "make client STACK=canada NAME=my-phone [PSK=1]   add a client + QR code"
	@echo "make check                    type-check index.ts"
	@echo "make stacks                   list stacks"

# Fail early (with a hint) when a target needs a stack.
need-stack:
	@test -n "$(STACK)" || { echo "STACK is required, e.g. make $(MAKECMDGOALS) STACK=canada"; exit 1; }

up: need-stack
	pulumi up -f --refresh -s $(STACK)

preview: need-stack
	pulumi preview --refresh -s $(STACK)

destroy: need-stack
	pulumi destroy -s $(STACK)

client: need-stack
	@test -n "$(NAME)" || { echo "NAME is required, e.g. make client STACK=$(STACK) NAME=my-phone"; exit 1; }
	pulumi stack select $(STACK)
	node add-client.js "$(NAME)" $(if $(PSK),--psk)

check:
	npx tsc --noEmit

stacks:
	pulumi stack ls
