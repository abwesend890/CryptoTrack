default:
	docker compose up --force-recreate

build:
	docker compose up --build --force-recreate 
	#docker compose up --build --force-recreate --no-log-prefix  
