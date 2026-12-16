defmodule SafeFetchTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias SafeFetch.TestSite

  doctest SafeFetch

  # The test server runs on loopback, which the guard refuses by default: only
  # allow 127.0.0.1 in loopback tests so other forbidden addresses stay blocked.
  defp loopback_only({127, 0, 0, 1}), do: true
  defp loopback_only(address), do: SafeFetch.public_address?(address)

  defp loopback_v6_only({0, 0, 0, 0, 0, 0, 0, 1}), do: true
  defp loopback_v6_only(address), do: SafeFetch.public_address?(address)

  defp get(url, opts \\ []), do: SafeFetch.get(url, [allowed_address?: &loopback_only/1] ++ opts)

  describe "public_address?/1" do
    test "refuses private, loopback, link-local, CGNAT, multicast, docs, and reserved addresses" do
      for address <- [
            # IPv4 reserved CIDR boundaries
            {0, 0, 0, 0},
            {0, 255, 255, 255},
            {10, 0, 0, 0},
            {10, 1, 2, 3},
            {10, 255, 255, 255},
            {100, 64, 0, 0},
            {100, 127, 255, 255},
            {127, 0, 0, 1},
            {127, 255, 255, 255},
            {169, 254, 0, 0},
            {169, 254, 169, 254},
            {169, 254, 255, 255},
            {172, 16, 0, 0},
            {172, 31, 255, 255},
            {192, 0, 0, 0},
            {192, 0, 0, 255},
            {192, 0, 2, 0},
            {192, 0, 2, 255},
            {192, 168, 0, 0},
            {192, 168, 255, 255},
            {198, 18, 0, 0},
            {198, 19, 255, 255},
            {198, 51, 100, 0},
            {198, 51, 100, 255},
            {203, 0, 113, 0},
            {203, 0, 113, 255},
            {224, 0, 0, 0},
            {240, 0, 0, 1},
            {255, 255, 255, 255},
            # IPv6 special / non-public ranges
            {0, 0, 0, 0, 0, 0, 0, 0},
            {0, 0, 0, 0, 0, 0, 0, 1},
            {0x0100, 0, 0, 0, 0, 0, 0, 1},
            {0x2001, 0x0000, 0, 0, 0, 0, 0, 1},
            {0x2001, 0x01FF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF},
            {0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1},
            {0x2002, 0x7F00, 0x0001, 0, 0, 0, 0, 1},
            {0x3FFF, 0x0000, 0, 0, 0, 0, 0, 1},
            {0x3FFF, 0x0FFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF},
            {0x4000, 0, 0, 0, 0, 0, 0, 1},
            {0xFC00, 0, 0, 0, 0, 0, 0, 1},
            {0xFD12, 0x3456, 0, 0, 0, 0, 0, 1},
            {0xFE80, 0, 0, 0, 0, 0, 0, 1},
            {0xFEC0, 0, 0, 0, 0, 0, 0, 1},
            {0xFF02, 0, 0, 0, 0, 0, 0, 1},
            # IPv4-mapped & NAT64 wrapping non-public IPv4
            {0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001},
            {0, 0, 0, 0, 0, 0xFFFF, 0xA9FE, 0xA9FE},
            {0, 0, 0, 0, 0xFFFF, 0, 0x5DB8, 0xD822},
            {0x64, 0xFF9B, 0, 0, 0, 0, 0x0A00, 0x0001},
            {0x64, 0xFF9B, 0, 0, 0, 0, 0xA9FE, 0xA9FE},
            {0x64, 0xFF9B, 1, 0, 0, 0, 0x5DB8, 0xD822},
            # Out-of-range / invalid tuples and non-tuples
            {256, 0, 0, 1},
            {-1, 0, 0, 1},
            {0x2606, -1, 0, 0, 0, 0, 0, 1},
            {0x2606, 0x10000, 0, 0, 0, 0, 0, 1},
            "93.184.216.34",
            nil
          ] do
        refute SafeFetch.public_address?(address), inspect(address)
      end
    end

    test "allows public IPv4, IPv6, IPv4-mapped, and NAT64 public addresses right outside reserved CIDRs" do
      for address <- [
            {1, 0, 0, 0},
            {9, 255, 255, 255},
            {11, 0, 0, 0},
            {100, 63, 255, 255},
            {100, 128, 0, 0},
            {169, 253, 255, 255},
            {169, 255, 0, 0},
            {172, 15, 255, 255},
            {172, 32, 0, 0},
            {192, 0, 1, 1},
            {192, 167, 255, 255},
            {192, 169, 0, 0},
            {198, 17, 255, 255},
            {198, 20, 0, 0},
            {223, 255, 255, 255},
            {93, 184, 216, 34},
            {8, 8, 8, 8},
            # IPv6 public boundaries
            {0x2000, 0, 0, 0, 0, 0, 0, 1},
            {0x2001, 0x0200, 0, 0, 0, 0, 0, 1},
            {0x2001, 0x0DB7, 0, 0, 0, 0, 0, 1},
            {0x2001, 0x0DB9, 0, 0, 0, 0, 0, 1},
            {0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111},
            {0x3FFF, 0x1000, 0, 0, 0, 0, 0, 1},
            # IPv4-mapped & NAT64 wrapping public IPv4 (93.184.216.34)
            {0, 0, 0, 0, 0, 0xFFFF, 0x5DB8, 0xD822},
            {0x64, 0xFF9B, 0, 0, 0, 0, 0x5DB8, 0xD822}
          ] do
        assert SafeFetch.public_address?(address), inspect(address)
      end
    end
  end

  describe "get/2 SSRF guards" do
    test "allows only http and https URLs" do
      for url <- [
            "ftp://example.com/a.png",
            "gopher://127.0.0.1:6379/_INFO",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://93.184.216.34:99999/a.png",
            "http://93.184.216.34:0/a.png",
            "http:///no-host",
            "/files/x",
            "",
            nil
          ] do
        assert SafeFetch.get(url) == {:error, :invalid_url}, inspect(url)
      end
    end

    test "blocks internal addresses across IP, hostname, userinfo, and alternative IP encodings" do
      for url <- [
            "http://127.0.0.1/a.png",
            "HTTP://127.0.0.1/a.png",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/a.png",
            "http://[::]/a.png",
            "http://[::ffff:127.0.0.1]/a.png",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
            "http://10.0.0.1/a.png",
            "http://localhost/a.png",
            "http://example.com@127.0.0.1/secret",
            "http://2130706433/secret",
            "http://0x7f000001/secret",
            "http://0177.0.0.1/secret",
            "http://127.1/secret",
            "http://0/secret"
          ] do
        assert SafeFetch.get(url) == {:error, :forbidden_address}, url
      end
    end

    test "blocks redirects to internal addresses, invalid schemes, and malformed locations" do
      site = TestSite.start()

      assert get("#{site}/redirect?to=http://169.254.169.254/latest/meta-data/") ==
               {:error, :forbidden_address}

      assert get("#{site}/redirect?to=#{URI.encode_www_form("//169.254.169.254/latest/")}") ==
               {:error, :forbidden_address}

      assert get("#{site}/redirect?to=#{URI.encode_www_form("http://[::1]:1/")}") ==
               {:error, :forbidden_address}

      assert get("#{site}/redirect?to=#{URI.encode_www_form("file:///etc/passwd")}") ==
               {:error, :invalid_url}

      assert get("#{site}/redirect?to=#{URI.encode_www_form("ftp://example.com/a")}") ==
               {:error, :invalid_url}

      assert get("#{site}/redirect?to=#{URI.encode_www_form("http://evil:badport/x")}") ==
               {:error, :invalid_url}

      assert get("#{site}/redirect?to=#{URI.encode_www_form("http://[invalid")}") ==
               {:error, :invalid_url}
    end

    test "refuses a host if any resolved IPv4 or IPv6 address is private" do
      mixed_v4 = fn _host, family, _timeout ->
        case family do
          :inet -> {:ok, [{93, 184, 216, 34}, {10, 0, 0, 1}]}
          :inet6 -> {:error, :nxdomain}
        end
      end

      mixed_v4_v6 = fn _host, family, _timeout ->
        case family do
          :inet -> {:ok, [{93, 184, 216, 34}]}
          :inet6 -> {:ok, [{0xFE80, 0, 0, 0, 0, 0, 0, 1}]}
        end
      end

      assert SafeFetch.get("http://mixed-v4.invalid/", lookup: mixed_v4) ==
               {:error, :forbidden_address}

      assert SafeFetch.get("http://mixed-v6.invalid/", lookup: mixed_v4_v6) ==
               {:error, :forbidden_address}
    end

    test "pins DNS resolution per request (prevents DNS rebinding) and preserves the Host header" do
      site = TestSite.start()
      %{port: port} = URI.new!(site)
      calls = start_supervised!({Agent, fn -> 0 end})

      # First resolution returns loopback (allowed by test predicate); any second
      # resolution would return a forbidden address if SafeFetch re-resolved.
      lookup = fn ~c"pinned.example.test", family, _timeout ->
        count = Agent.get_and_update(calls, &{&1 + 1, &1 + 1})

        case {family, count} do
          {:inet, 1} -> {:ok, [{127, 0, 0, 1}]}
          {:inet6, 2} -> {:error, :nxdomain}
          _ -> {:ok, [{10, 0, 0, 1}]}
        end
      end

      assert {:ok, body} =
               get("http://pinned.example.test:#{port}/echo-headers", lookup: lookup)

      assert body =~ "host=pinned.example.test:#{port}"
      assert Agent.get(calls, & &1) == 2
    end

    test "returns :unreachable for an unresolvable host or a crashing resolver" do
      assert SafeFetch.get("http://safefetch-nowhere.invalid/a.png") == {:error, :unreachable}

      crashing_lookup = fn _host, _family, _timeout -> raise "resolver boom" end

      capture_log(fn ->
        assert SafeFetch.get("http://crash-dns.invalid/a.png", lookup: crashing_lookup) ==
                 {:error, :unreachable}
      end)
    end

    test "times out before DNS resolution when no time budget remains" do
      assert SafeFetch.get("http://safefetch-nowhere.invalid/a.png", timeout_ms: 0) ==
               {:error, :timeout}
    end

    test "bounds a hanging DNS resolver to the remaining time budget" do
      hanging_lookup = fn _host, _family, _timeout ->
        receive do
          :never -> :ok
        end
      end

      assert SafeFetch.get("http://slow-dns.invalid/a.png",
               timeout_ms: 50,
               lookup: hanging_lookup
             ) == {:error, :timeout}
    end
  end

  describe "get/2 HTTP behavior" do
    setup do
      %{site: TestSite.start()}
    end

    test "downloads the response body, empty bodies, and preserves query strings", %{site: site} do
      assert get("#{site}/hello") == {:ok, "hello world"}
      assert get("#{site}/empty") == {:ok, ""}
      assert get("#{site}/echo-query?a=1&b=two") == {:ok, "a=1&b=two"}
    end

    test "works over IPv6 loopback" do
      v6_site = TestSite.start_ipv6()

      assert SafeFetch.get("#{v6_site}/hello", allowed_address?: &loopback_v6_only/1) ==
               {:ok, "hello world"}
    end

    test "sends default user-agent and forwards custom headers", %{site: site} do
      assert {:ok, body} = get("#{site}/echo-headers")
      assert body =~ "user-agent=SafeFetch|accept=|"

      assert {:ok, body} = get("#{site}/echo-headers", headers: [{"accept", "image/*"}])
      assert body =~ "user-agent=SafeFetch|accept=image/*|"

      assert {:ok, body} =
               get("#{site}/echo-headers",
                 headers: [{"User-Agent", "CustomApp/1.0"}, {"accept", "application/json"}]
               )

      assert body =~ "user-agent=CustomApp/1.0|accept=application/json|"
    end

    test "keeps sensitive headers on same-origin redirects and strips them cross-origin", %{
      site: site1
    } do
      site2 = TestSite.start()

      headers = [
        {"Authorization", "Bearer secret-token"},
        {"Cookie", "sid=abc"},
        {"Accept", "text/plain"}
      ]

      assert {:ok, same_origin} =
               get("#{site1}/redirect?to=/echo-headers", headers: headers)

      assert same_origin =~ "accept=text/plain|authorization=Bearer secret-token|cookie=sid=abc"

      target = URI.encode_www_form("#{site2}/echo-headers")

      assert {:ok, cross_origin} =
               get("#{site1}/redirect?to=#{target}", headers: headers)

      assert cross_origin =~ "accept=text/plain|authorization=|cookie="
    end

    test "follows 301, 302, 303, 307, 308 redirects and handles missing Location", %{site: site} do
      for status <- [301, 302, 303, 307, 308] do
        assert get("#{site}/redirect?status=#{status}&to=/hello") == {:ok, "hello world"}
      end

      assert get("#{site}/redirect-no-location") == {:error, {:http_status, 302}}
    end

    test "enforces exact max_redirects boundary and rejects redirect loops", %{site: site} do
      assert get("#{site}/redirect-chain?left=2", max_redirects: 2) == {:ok, "done"}

      assert get("#{site}/redirect-chain?left=2", max_redirects: 1) ==
               {:error, :too_many_redirects}

      assert get("#{site}/redirect?to=/hello", max_redirects: 0) ==
               {:error, :too_many_redirects}

      assert get("#{site}/loop") == {:error, :too_many_redirects}
    end

    test "enforces exact max_bytes boundary", %{site: site} do
      assert get("#{site}/bytes?n=100", max_bytes: 100) == {:ok, :binary.copy("a", 100)}
      assert get("#{site}/bytes?n=101", max_bytes: 100) == {:error, :too_large}
      assert get("#{site}/large", max_bytes: 50_000) == {:error, :too_large}
    end

    test "enforces cumulative timeout across redirects and slow responses", %{site: site} do
      assert get("#{site}/slow", timeout_ms: 200) == {:error, :timeout}

      assert get("#{site}/redirect-chain?left=4&delay_ms=60", timeout_ms: 150) ==
               {:error, :timeout}
    end

    test "returns {:http_status, status} on non-200 responses", %{site: site} do
      for status <- [201, 204, 403, 404, 500] do
        assert get("#{site}/status?code=#{status}") == {:error, {:http_status, status}}
      end
    end

    test "returns :unreachable on connection refused or abrupt peer close" do
      # Grab an ephemeral port and close it immediately so connection is refused
      {:ok, sock} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, reuseaddr: true])
      {:ok, closed_port} = :inet.port(sock)
      :ok = :gen_tcp.close(sock)

      assert get("http://127.0.0.1:#{closed_port}/") == {:error, :unreachable}

      # Accept one connection and close it immediately without replying
      {:ok, listen} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
      {:ok, drop_port} = :inet.port(listen)

      task =
        Task.async(fn ->
          {:ok, client} = :gen_tcp.accept(listen, 2_000)
          :gen_tcp.close(client)
          :gen_tcp.close(listen)
        end)

      assert get("http://127.0.0.1:#{drop_port}/") == {:error, :unreachable}
      Task.await(task)
    end
  end
end
