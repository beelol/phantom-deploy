FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY appstoreconnect/ appstoreconnect/
COPY internal/ internal/
COPY cmd/ cmd/
ENV CGO_ENABLED=0 GOMAXPROCS=2
RUN go test -p 1 ./... && go build -trimpath -ldflags="-s -w" -o /out/phantom-deploy ./cmd/phantom-deploy
RUN mkdir /state && touch /state/.volume

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build --chown=65532:65532 /state /var/lib/phantom-deploy
COPY --from=build /out/phantom-deploy /phantom-deploy
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=20s --timeout=3s --start-period=4s --retries=3 CMD ["/phantom-deploy", "healthcheck"]
ENTRYPOINT ["/phantom-deploy"]
