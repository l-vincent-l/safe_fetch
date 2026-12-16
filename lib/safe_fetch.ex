defmodule SafeFetch do
  @moduledoc """
  SSRF-safe HTTP/HTTPS downloader built directly on `Mint`.

  `SafeFetch` downloads user-supplied URLs while preventing Server-Side Request
  Forgery (SSRF) and unbounded resource consumption:

    * only `http` and `https` URLs with a non-empty host and valid port are
      accepted;
    * credentials headers (`Authorization`, `Proxy-Authorization`, `Cookie`) are
      refused on cleartext `http://` requests;
    * the host is resolved once (IPv4 and IPv6), and the request is refused if
      *any* resolved address is private, loopback, link-local, CGNAT, multicast,
      documentation, or reserved — including cloud metadata (`169.254.169.254`),
      IPv4-mapped IPv6 (`::ffff:a.b.c.d`), and NAT64 (`64:ff9b::a.b.c.d`);
    * the TCP/TLS connection is made directly to the validated IP address while
      preserving the original hostname for the `Host` header and TLS SNI /
      certificate verification (preventing DNS rebinding);
    * DNS resolution, TCP/TLS handshake, request sending, response reading, and
      connection closing are strictly bounded by a single `:timeout_ms` deadline
      in isolated worker processes whose lifetime is tied to the caller;
    * every redirect target is strictly parsed and re-validated up to
      `:max_redirects`, and only safe headers (`Accept`, `Accept-Encoding`,
      `Accept-Language`, `User-Agent`) are forwarded across origins;
    * response bytes are streamed and capped at `:max_bytes`.
  """

  @default_max_bytes 10_000_000
  @default_timeout_ms 15_000
  @default_max_redirects 5
  @default_user_agent "SafeFetch"

  @cleartext_forbidden_headers ["authorization", "proxy-authorization", "cookie"]
  @cross_origin_safe_headers ["accept", "accept-encoding", "accept-language", "user-agent"]

  @type header :: {String.t(), String.t()}

  @type error_reason ::
          :invalid_url
          | :insecure_credentials
          | :forbidden_address
          | :unreachable
          | :too_large
          | :timeout
          | :too_many_redirects
          | {:http_status, pos_integer()}

  @type option ::
          {:max_bytes, pos_integer()}
          | {:timeout_ms, non_neg_integer()}
          | {:max_redirects, non_neg_integer()}
          | {:headers, [header()]}
          | {:allowed_address?, (:inet.ip_address() -> boolean())}
          | {:lookup,
             (charlist(), :inet | :inet6, timeout() ->
                {:ok, [:inet.ip_address()]} | {:error, term()})}

  @doc """
  Fetches the response body at `url` over HTTP or HTTPS.

  Returns `{:ok, binary}` on HTTP `200`, or `{:error, reason}` where `reason`
  is one of `:invalid_url`, `:insecure_credentials`, `:forbidden_address`,
  `:unreachable`, `:too_large`, `:timeout`, `:too_many_redirects`, or
  `{:http_status, status}`.

  Raises `ArgumentError` if `:max_bytes`, `:timeout_ms`, or `:max_redirects` is
  provided with an invalid value.

  ## Options

    * `:max_bytes` — maximum response body size in bytes, positive integer
      (default `10_000_000`).
    * `:timeout_ms` — total time budget in milliseconds across DNS resolution,
      redirects, and body download, non-negative integer (default `15_000`).
    * `:max_redirects` — maximum number of redirects to follow, non-negative
      integer (default `5`).
    * `:headers` — list of `{name, value}` request headers (default `[]`). A
      default `{"user-agent", "SafeFetch"}` header is added unless the caller
      provides one. `Authorization`, `Proxy-Authorization`, and `Cookie` are
      refused on cleartext `http://` URLs, and only safe headers are forwarded
      across origins.
    * `:allowed_address?` — predicate `(:inet.ip_address() -> boolean())`
      deciding whether a resolved IP may be contacted (default
      `&SafeFetch.public_address?/1`).
    * `:lookup` — custom DNS resolver `(charlist, :inet | :inet6, timeout -> {:ok, [ip]} | {:error, term})`
      (default `&:inet.getaddrs/3`).

  ## Examples

      iex> SafeFetch.get("ftp://example.com/file.txt")
      {:error, :invalid_url}

      iex> SafeFetch.get("http://127.0.0.1/secret")
      {:error, :forbidden_address}
  """
  @spec get(String.t() | term(), [option()]) :: {:ok, binary()} | {:error, error_reason()}
  def get(url, opts \\ []) do
    max_bytes = fetch_pos_integer(opts, :max_bytes, @default_max_bytes)
    timeout_ms = fetch_non_neg_integer(opts, :timeout_ms, @default_timeout_ms)
    max_redirects = fetch_non_neg_integer(opts, :max_redirects, @default_max_redirects)

    opts =
      opts
      |> Keyword.put(:max_bytes, max_bytes)
      |> Keyword.put_new(:allowed_address?, &public_address?/1)
      |> Keyword.put(:deadline, now_ms() + timeout_ms)

    do_get(url, opts, max_redirects)
  end

  defp fetch_pos_integer(opts, key, default) do
    case Keyword.fetch(opts, key) do
      :error ->
        default

      {:ok, value} when is_integer(value) and value > 0 ->
        value

      {:ok, value} ->
        raise ArgumentError,
              "expected #{inspect(key)} to be a positive integer, got: #{inspect(value)}"
    end
  end

  defp fetch_non_neg_integer(opts, key, default) do
    case Keyword.fetch(opts, key) do
      :error ->
        default

      {:ok, value} when is_integer(value) and value >= 0 ->
        value

      {:ok, value} ->
        raise ArgumentError,
              "expected #{inspect(key)} to be a non-negative integer, got: #{inspect(value)}"
    end
  end

  defp do_get(_url, _opts, remaining_redirects) when remaining_redirects < 0,
    do: {:error, :too_many_redirects}

  defp do_get(url, opts, remaining_redirects) do
    with {:ok, uri} <- parse(url),
         :ok <- check_transport_headers(uri, opts),
         {:ok, address} <- resolve(uri.host, opts),
         {:ok, response} <- request(uri, address, opts) do
      case response do
        {:redirect, location} ->
          follow_redirect(uri, location, opts, remaining_redirects - 1)

        {:ok, data} ->
          {:ok, data}
      end
    end
  end

  defp check_transport_headers(%URI{scheme: "http"}, opts) do
    headers = Keyword.get(opts, :headers, [])

    if Enum.any?(headers, fn {name, _} ->
         String.downcase(name) in @cleartext_forbidden_headers
       end),
       do: {:error, :insecure_credentials},
       else: :ok
  end

  defp check_transport_headers(_uri, _opts), do: :ok

  defp follow_redirect(uri, location, opts, remaining_redirects) do
    case URI.new(String.trim(location)) do
      {:ok, rel} ->
        next_uri = URI.merge(uri, rel)
        next_opts = maybe_filter_cross_origin_headers(uri, next_uri, opts)
        do_get(URI.to_string(next_uri), next_opts, remaining_redirects)

      {:error, _} ->
        {:error, :invalid_url}
    end
  end

  defp maybe_filter_cross_origin_headers(from_uri, to_uri, opts) do
    if same_origin?(from_uri, to_uri),
      do: opts,
      else: Keyword.update(opts, :headers, [], &filter_cross_origin_headers/1)
  end

  defp filter_cross_origin_headers(headers) do
    Enum.filter(headers, fn {name, _value} ->
      String.downcase(name) in @cross_origin_safe_headers
    end)
  end

  defp same_origin?(a, b) do
    a.scheme == b.scheme and
      effective_port(a) == effective_port(b) and
      is_binary(a.host) and is_binary(b.host) and
      String.downcase(a.host) == String.downcase(b.host)
  end

  defp effective_port(%URI{port: port}) when is_integer(port), do: port
  defp effective_port(%URI{scheme: scheme}), do: URI.default_port(scheme)

  defp parse(url) when is_binary(url) do
    case URI.new(String.trim(url)) do
      {:ok, %URI{scheme: scheme, host: host, port: port} = uri}
      when scheme in ["http", "https"] and is_binary(host) and host != "" and port in 1..65_535 ->
        {:ok, uri}

      _ ->
        {:error, :invalid_url}
    end
  end

  defp parse(_url), do: {:error, :invalid_url}

  # The address to connect to: the host's first resolved address, if all of them
  # are allowed.
  defp resolve(host, opts) do
    host = host |> String.trim_leading("[") |> String.trim_trailing("]")
    charlist = String.to_charlist(host)

    case :inet.parse_address(charlist) do
      {:ok, address} ->
        check_addresses([address], opts[:allowed_address?])

      {:error, _} ->
        with {:ok, addresses} <- lookup_addrs(charlist, opts) do
          check_addresses(addresses, opts[:allowed_address?])
        end
    end
  end

  # `:inet.getaddrs/3` forwards to the native OS resolver by default, which
  # ignores its timeout argument on OTP; isolate the lookup in a guarded worker
  # so `remaining(opts)` truly bounds DNS wait time and cleans up if caller dies.
  defp lookup_addrs(charlist, opts) do
    lookup = opts[:lookup] || (&:inet.getaddrs/3)

    Enum.reduce_while([:inet, :inet6], {:ok, []}, fn family, {:ok, acc} ->
      lookup_family(lookup, charlist, family, acc, opts)
    end)
  end

  defp lookup_family(lookup, charlist, family, acc, opts) do
    timeout = remaining(opts)
    call = fn -> lookup.(charlist, family, timeout) end

    case run_bounded(call, timeout, {:error, :unreachable}) do
      {:ok, addresses} -> {:cont, {:ok, acc ++ addresses}}
      {:error, :timeout} -> {:halt, {:error, :timeout}}
      {:error, _} -> {:cont, {:ok, acc}}
    end
  end

  # Runs `fun.()` in an isolated worker supervised by a tiny guardian process.
  # Guarantees:
  #   * strict return within `timeout` ms (even when OS DNS, TCP+TLS handshake,
  #     request send, or TLS close would otherwise block longer);
  #   * immediate worker termination if the caller dies;
  #   * worker crashes are translated to `crash_result`.
  defp run_bounded(_fun, 0, _crash_result), do: {:error, :timeout}

  defp run_bounded(fun, timeout, crash_result) do
    caller = self()
    tag = make_ref()

    {guardian, ref} =
      spawn_monitor(fn ->
        guardian_loop(caller, tag, fun, crash_result)
      end)

    receive do
      {^tag, result} ->
        Process.demonitor(ref, [:flush])
        result

      {:DOWN, ^ref, :process, ^guardian, _reason} ->
        crash_result
    after
      timeout ->
        send(guardian, {:cancel, tag})
        flush_after_cancel(ref, tag)
        {:error, :timeout}
    end
  end

  defp guardian_loop(caller, tag, fun, crash_result) do
    caller_ref = Process.monitor(caller)
    me = self()
    worker_tag = make_ref()

    {worker, worker_ref} =
      spawn_monitor(fn ->
        send(me, {worker_tag, fun.()})
      end)

    receive do
      {^worker_tag, result} ->
        Process.demonitor(worker_ref, [:flush])
        send(caller, {tag, result})

      {:DOWN, ^worker_ref, :process, ^worker, _reason} ->
        send(caller, {tag, crash_result})

      {:cancel, ^tag} ->
        Process.exit(worker, :kill)

      {:DOWN, ^caller_ref, :process, ^caller, _reason} ->
        Process.exit(worker, :kill)
    end
  end

  defp flush_after_cancel(ref, tag) do
    receive do
      {:DOWN, ^ref, :process, _pid, _reason} -> :ok
    after
      50 -> Process.demonitor(ref, [:flush])
    end

    receive do
      {^tag, _result} -> :ok
    after
      0 -> :ok
    end
  end

  defp check_addresses([], _allowed?), do: {:error, :unreachable}

  defp check_addresses(addresses, allowed?) do
    if Enum.all?(addresses, allowed?),
      do: {:ok, hd(addresses)},
      else: {:error, :forbidden_address}
  end

  defp request(uri, address, opts) do
    run_bounded(
      fn -> do_request(uri, address, opts) end,
      remaining(opts),
      {:error, :unreachable}
    )
  end

  defp do_request(uri, address, opts) do
    scheme = scheme_atom(uri.scheme)
    path = (uri.path || "/") <> if(uri.query, do: "?" <> uri.query, else: "")
    inet6 = tuple_size(address) == 8
    headers = request_headers(opts)

    case remaining(opts) do
      0 ->
        {:error, :timeout}

      timeout ->
        with {:ok, conn} <- connect(scheme, address, uri.port, uri.host, inet6, timeout),
             {:ok, conn, ref} <- Mint.HTTP.request(conn, "GET", path, headers, nil) do
          receive_response(conn, ref, %{status: nil, headers: [], data: [], size: 0}, opts)
        else
          {:error, conn, %Mint.TransportError{reason: :timeout}} ->
            close(conn, {:error, :timeout})

          {:error, conn, _error} ->
            close(conn, {:error, :unreachable})

          {:error, %Mint.TransportError{reason: :timeout}} ->
            {:error, :timeout}

          {:error, _error} ->
            {:error, :unreachable}
        end
    end
  end

  defp scheme_atom("http"), do: :http
  defp scheme_atom("https"), do: :https

  defp request_headers(opts) do
    headers = Keyword.get(opts, :headers, [])

    if Enum.any?(headers, fn {name, _value} -> String.downcase(name) == "user-agent" end) do
      headers
    else
      [{"user-agent", @default_user_agent} | headers]
    end
  end

  defp connect(scheme, address, port, host, inet6, timeout) do
    Mint.HTTP.connect(scheme, address, port,
      hostname: host,
      mode: :passive,
      protocols: [:http1],
      transport_opts: [timeout: timeout, send_timeout: timeout, inet6: inet6]
    )
  end

  defp receive_response(conn, ref, acc, opts) do
    case Mint.HTTP.recv(conn, 0, remaining(opts)) do
      {:ok, conn, responses} ->
        handle_responses(conn, ref, responses, acc, opts)

      {:error, conn, %Mint.TransportError{reason: :timeout}, _responses} ->
        close(conn, {:error, :timeout})

      {:error, conn, _error, _responses} ->
        close(conn, {:error, :unreachable})
    end
  end

  defp handle_responses(conn, ref, responses, acc, opts) do
    case Enum.reduce_while(responses, {:cont, acc}, &response(&1, &2, ref, opts)) do
      {:cont, acc} ->
        if remaining(opts) > 0,
          do: receive_response(conn, ref, acc, opts),
          else: close(conn, {:error, :timeout})

      {:done, acc} ->
        close(conn, finish(acc))

      {:error, reason} ->
        close(conn, {:error, reason})
    end
  end

  # Reset headers on each status line so informational responses (e.g. 103 Early
  # Hints) cannot leak headers such as `Location` into the final response.
  defp response({:status, ref, status}, {:cont, acc}, ref, _opts),
    do: {:cont, {:cont, %{acc | status: status, headers: []}}}

  defp response({:headers, ref, headers}, {:cont, acc}, ref, _opts),
    do: {:cont, {:cont, %{acc | headers: acc.headers ++ headers}}}

  defp response({:data, ref, data}, {:cont, acc}, ref, opts) do
    size = acc.size + byte_size(data)

    if size > opts[:max_bytes],
      do: {:halt, {:error, :too_large}},
      else: {:cont, {:cont, %{acc | data: [acc.data | data], size: size}}}
  end

  defp response({:done, ref}, {:cont, acc}, ref, _opts), do: {:halt, {:done, acc}}
  defp response(_response, state, _ref, _opts), do: {:cont, state}

  defp finish(%{status: status, headers: headers}) when status in [301, 302, 303, 307, 308] do
    case List.keyfind(headers, "location", 0) do
      {_, location} -> {:ok, {:redirect, location}}
      nil -> {:error, {:http_status, status}}
    end
  end

  defp finish(%{status: 200, data: data}), do: {:ok, {:ok, IO.iodata_to_binary(data)}}
  defp finish(%{status: status}), do: {:error, {:http_status, status}}

  defp close(conn, result) do
    Mint.HTTP.close(conn)
    result
  end

  defp remaining(opts), do: max(opts[:deadline] - now_ms(), 0)

  defp now_ms, do: System.monotonic_time(:millisecond)

  @doc """
  Returns `true` if `address` (an IPv4 or IPv6 tuple) is publicly routable.

  Rejects private, loopback, link-local, shared (CGNAT), multicast, reserved,
  and documentation ranges. IPv4-mapped (`::ffff:a.b.c.d`) and NAT64
  (`64:ff9b::a.b.c.d`) IPv6 addresses are evaluated against their embedded IPv4
  address.

  ## Examples

      iex> SafeFetch.public_address?({93, 184, 216, 34})
      true

      iex> SafeFetch.public_address?({127, 0, 0, 1})
      false

      iex> SafeFetch.public_address?({169, 254, 169, 254})
      false

      iex> SafeFetch.public_address?({0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111})
      true
  """
  @spec public_address?(:inet.ip_address() | term()) :: boolean()
  def public_address?({a, b, c, d} = address)
      when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255,
      do: not reserved_ipv4?(address)

  # ::ffff:a.b.c.d (mapped), 64:ff9b::a.b.c.d (NAT64)
  def public_address?({0, 0, 0, 0, 0, 0xFFFF, ab, cd})
      when ab in 0..0xFFFF and cd in 0..0xFFFF,
      do: public_address?(ipv4(ab, cd))

  def public_address?({0x64, 0xFF9B, 0, 0, 0, 0, ab, cd})
      when ab in 0..0xFFFF and cd in 0..0xFFFF,
      do: public_address?(ipv4(ab, cd))

  def public_address?({a, b, c, d, e, f, g, h} = address)
      when a in 0..0xFFFF and b in 0..0xFFFF and c in 0..0xFFFF and d in 0..0xFFFF and
             e in 0..0xFFFF and f in 0..0xFFFF and g in 0..0xFFFF and h in 0..0xFFFF,
      do: public_ipv6?(address)

  def public_address?(_address), do: false

  @reserved_ipv4_cidrs [
    # RFC 1122 "this network"
    {{0, 0, 0, 0}, 8},
    # RFC 1918 private
    {{10, 0, 0, 0}, 8},
    # RFC 6598 CGNAT shared address space
    {{100, 64, 0, 0}, 10},
    # RFC 1122 loopback
    {{127, 0, 0, 0}, 8},
    # RFC 3927 link-local (includes cloud metadata 169.254.169.254)
    {{169, 254, 0, 0}, 16},
    # RFC 1918 private
    {{172, 16, 0, 0}, 12},
    # RFC 6890 IETF protocol assignments
    {{192, 0, 0, 0}, 24},
    # RFC 5737 TEST-NET-1
    {{192, 0, 2, 0}, 24},
    # RFC 1918 private
    {{192, 168, 0, 0}, 16},
    # RFC 2544 benchmarking
    {{198, 18, 0, 0}, 15},
    # RFC 5737 TEST-NET-2
    {{198, 51, 100, 0}, 24},
    # RFC 5737 TEST-NET-3
    {{203, 0, 113, 0}, 24},
    # Multicast (224.0.0.0/4) and reserved/broadcast (240.0.0.0/4)
    {{224, 0, 0, 0}, 3}
  ]

  defp reserved_ipv4?(address) do
    ip = ipv4_to_int(address)

    Enum.any?(@reserved_ipv4_cidrs, fn {net, prefix} ->
      shift = 32 - prefix
      Bitwise.bsr(ip, shift) == Bitwise.bsr(ipv4_to_int(net), shift)
    end)
  end

  defp ipv4_to_int({a, b, c, d}) do
    Bitwise.bsl(a, 24) + Bitwise.bsl(b, 16) + Bitwise.bsl(c, 8) + d
  end

  # Global Unicast (2000::/3) only, excluding special-purpose sub-ranges:
  # IETF protocol assignments / Teredo / benchmarking / ORCHID (2001::/23),
  # documentation (2001:db8::/32, 3fff::/20) and 6to4 (2002::/16).
  defp public_ipv6?({a, b, _, _, _, _, _, _}) do
    Bitwise.band(a, 0xE000) == 0x2000 and not special_ipv6_unicast?(a, b)
  end

  defp special_ipv6_unicast?(0x2001, b), do: Bitwise.band(b, 0xFE00) == 0 or b == 0x0DB8
  defp special_ipv6_unicast?(0x2002, _b), do: true
  defp special_ipv6_unicast?(0x3FFF, b), do: Bitwise.band(b, 0xF000) == 0
  defp special_ipv6_unicast?(_a, _b), do: false

  defp ipv4(ab, cd), do: {div(ab, 256), rem(ab, 256), div(cd, 256), rem(cd, 256)}
end
