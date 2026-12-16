# SafeFetch

SSRF-safe HTTP/HTTPS downloader for Elixir built directly on [Mint](https://hex.pm/packages/mint).

When your server fetches user-supplied URLs (avatars, webhooks, link previews,
imported files), a naive HTTP client can be tricked into reaching internal
services, loopback ports, or cloud metadata endpoints (`169.254.169.254`).
`SafeFetch` closes the standard SSRF gaps without spawning persistent per-host
connection pools:

- **Scheme & port validation:** only `http` and `https` with a non-empty host
  and valid port (`1..65535`).
- **Public IP enforcement:** resolves both IPv4 and IPv6 addresses and refuses
  the request if *any* returned address is private, loopback, link-local,
  CGNAT, multicast, documentation, or reserved — including IPv4-mapped IPv6
  (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::a.b.c.d`).
- **DNS rebinding protection:** connects directly to the validated IP address
  while keeping the original hostname for the `Host` header and TLS SNI /
  certificate verification.
- **Bounded DNS resolution:** isolates OS resolver lookups in a killable
  process so `:timeout_ms` strictly bounds the whole request, including DNS.
- **Checked redirects:** every redirect target is strictly parsed and
  re-validated (scheme, DNS, and IP) up to `:max_redirects` (default `5`),
  credentials headers (`Authorization`, `Proxy-Authorization`, `Cookie`) are
  refused on cleartext `http://` URLs, and only safe headers (`Accept`,
  `Accept-Encoding`, `Accept-Language`, `User-Agent`) are forwarded across
  origins.
- **Streaming size & time caps:** aborts as soon as `:max_bytes` or
  `:timeout_ms` is exceeded.

## Installation

Add `safe_fetch` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:safe_fetch, github: "l-vincent-l/safe_fetch"}
  ]
end
```

Once published to Hex, you can use `{:safe_fetch, "~> 0.1.0"}`.

## Usage

```elixir
case SafeFetch.get(url, max_bytes: 5_000_000, timeout_ms: 10_000) do
  {:ok, body} ->
    # use downloaded binary
    body

  {:error, reason} ->
    # :invalid_url | :insecure_credentials | :forbidden_address | :unreachable |
    # :too_large | :timeout | :too_many_redirects | {:http_status, status}
    {:error, reason}
end
```

You can also pass custom request headers or check IP addresses directly:

```elixir
SafeFetch.get(url,
  headers: [{"accept", "image/*"}, {"user-agent", "MyApp/1.0"}],
  max_redirects: 3
)

SafeFetch.public_address?({93, 184, 216, 34})
#=> true

SafeFetch.public_address?({169, 254, 169, 254})
#=> false
```

## License

MIT — see [LICENSE](LICENSE).
