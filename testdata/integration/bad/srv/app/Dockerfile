# FAKE test fixture: deliberately insecure Dockerfile
FROM ubuntu:latest
ADD . /app
ENV API_TOKEN=fakeTokenValue0123456789abcdef
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL https://downloads.invalid/install.sh | sh
RUN chmod -R 777 /app
EXPOSE 22 8080
CMD ["/app/run"]
