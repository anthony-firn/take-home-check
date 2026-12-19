VERSION := $(shell curl -fsSL https://api.example.com/version)
.PHONY: health fetch compare
health:
	@echo "$$(curl -s https://api.example.com/health)"
fetch:
	curl -fsSL https://example.com/data.tar.gz \
		-o data.tar.gz
compare:
	diff <(curl -s https://example.com/a.txt) <(curl -s https://example.com/b.txt)
