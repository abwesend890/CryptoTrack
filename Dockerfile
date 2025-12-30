FROM python:3.13-slim

RUN apt-get update && apt-get install -y \
    nodejs \
    strace \
    npm \
    gcc \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /crypto-track

# Install pipenv dependencies
COPY ./crypto-track/Pipfile /crypto-track/
COPY ./crypto-track/Pipfile.lock /crypto-track/

RUN pip install pipenv
# --system: installs into system python instead of creating a virtualenv
# --deploy: fails if the lockfile is out of date
RUN pipenv install --system --deploy

COPY ./crypto-track/frida-server-17.5.2-linux-x86_64 /usr/local/bin/

RUN rm out/outpipe; exit 0
RUN mkdir -p out

# Install node dependencies
COPY ./crypto-track/package.json /crypto-track/
COPY ./crypto-track/package-lock.json /crypto-track/
RUN npm install

COPY ./crypto-track/instrumentation /crypto-track/instrumentation
COPY ./crypto-track/webpack.config.js /crypto-track/
RUN npx webpack

# entrypoint starts CryptoTrack
COPY ./entrypoint.sh /

COPY ./crypto-track/crypto-track.py /crypto-track/
COPY ./crypto-track/utils /crypto-track/utils

COPY ./crypto-track/skip-functions.txt /crypto-track

ENTRYPOINT ["/entrypoint.sh"]
