.PHONY: build lint

build:
	task build
	task app:build

lint:
	task gen:ocsf:check
	gavel lint golangci-lint
	betterleaks dir .agents app cmd config contract docs/content docs/components docs/diagrams/how-recon-works.tsx docs/diagrams/package.json docs/theme docs/rspress.config.ts docs/package.json hack internal inventory templates .gavel.yaml .gitignore .gitmodules README.md Taskfile.yaml Makefile THIRD_PARTY_NOTICES.md embed.go go.mod go.sum --redact --no-banner
	task app:lint
