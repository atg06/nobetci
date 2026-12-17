# fake Dockerfile (test fixture)
FROM golang:latest AS build
RUN go build -o /out/app .

FROM alpine:3.20
RUN apk add --no-cache curl \
    # yorum satiri
    && adduser -D app
ADD https://example.invalid/x.tar.gz /opt/
USER root
USER app
USER root
EXPOSE 8080
CMD ["/app"]
