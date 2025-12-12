default:
	npx webpack

build:
	npx webpack

install:
	pipenv install
	npm install

shell:
	pipenv shell || exit 0

nginx: build shell
	sudo env PATH=$(PATH) python ./event_aggregator.py -n nginx -l libcrypto.so.3 --outfile debug_now_nginx

apache: build shell
	sudo env PATH=$(PATH) python ./event_aggregator.py -n httpd -l libcrypto.so.3 --outfile debug_now_apache
