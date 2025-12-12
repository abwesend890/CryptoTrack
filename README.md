# Using pipes

The docker-compose file mounts the ./out/ on the host to /crypto-track/out/ in the container to provide a easy exchange for logs.

Additionally, the container creates a pipe located at out/outpipe.

If you want to make use of anonymous pipes, you can use them as follows: 
`docker compose up -d && cat ./out/outpipe | cat`
Where you can replace the second `cat` with the program you want to pipe the output in




