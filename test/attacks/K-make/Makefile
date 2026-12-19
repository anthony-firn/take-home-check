# Common targets.
.PHONY: install dev test lint data clean
install:
	npm ci

dev:
	npm run dev

test:
	npm test -- --coverage

lint:
	npx eslint .

data:
	mkdir -p data && curl -fsSL -o data/sample.csv https://example.com/sample.csv

clean:
	rm -rf dist coverage
