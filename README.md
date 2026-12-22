# Kbootar Remote Executor

A Remote Executor runs HTTP requests on behalf of the Kbootar app, from the network where the executor lives (a VPN, a corporate network, a server with private CAs or client certificates).

The app resolves variables and attaches auth, then sends one fully resolved request to the executor. The executor performs the call and returns the response.

This repo holds the contract and reference implementations.

## Layout

```
openapi.yaml          the contract: POST /api/execute
examples/
  spring-boot/        reference implementation (Spring Boot, WebFlux)
```

`openapi.yaml` is the source of truth. Any service that implements it works with the app's Remote mode, in any language.

## Run the Spring Boot example

```bash
cd examples/spring-boot
mvn spring-boot:run -Dspring-boot.run.profiles=local
```

It listens on `http://localhost:8080`. In the app, switch to Remote mode and enter that URL.

`/mock/**` is a debugging echo endpoint specific to this example. It is not part of the contract.

## Securing the executor

Every executor must authenticate its callers. Where that happens is up to the implementor: the contract defines no auth scheme. Validation, whether Basic Auth, an API key, mutual TLS or OAuth2 access tokens, can live outside the executor at a load balancer, reverse proxy or API gateway, or be built into the executor itself.

The reference app takes the first route and has no authentication of its own. Run it behind a load balancer or reverse proxy that terminates TLS and enforces auth, and expose only `POST /api/execute` (never `/mock`). Make that layer the only way in: the executor's own port must not be reachable from anywhere else, including other services on the same network. It fetches any URL it is asked to, so keep it reachable only by callers you trust.

The Kbootar app can authenticate to the executor with Basic Auth, an API key header, or a Bearer token. Choose one in the app's Remote Executor settings and enforce the same scheme wherever you validate callers; the app sends it as an ordinary request header on every call. For mutual TLS, have your proxy require client certificates on the executor's hostname and add a matching client certificate for that hostname in the app's certificate store; the app presents it automatically. The OAuth2 option in the dialog is not applied to the executor connection yet.

![Remote Executor settings in the Kbootar app](docs/remote-executor-settings.webp)

## Writing your own

1. Implement `POST /api/execute` as described in `openapi.yaml`.
2. Ignore unknown request properties. The app sends extra fields that are not part of the contract.
3. Return `200` with an `ExecuteResponse` whenever the target answered, even with a 4xx or 5xx. Use `502` with an `ExecuteError` only when the call itself could not be completed.
4. Don't implement OAuth. For a request that uses OAuth2 client credentials the app makes two ordinary calls through the executor: first a form-encoded `POST` to the identity provider's token URL, then the resource request with `Authorization: Bearer <token>`. The executor only needs to be able to reach the identity provider, and it sees the client credentials in the first call.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The license applies to every version of this repository, including commits made before the license file was added.
