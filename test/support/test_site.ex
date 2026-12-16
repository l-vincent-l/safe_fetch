defmodule SafeFetch.TestSite do
  @moduledoc """
  Loopback HTTP server used by `SafeFetchTest`.

  Serves `/hello`, `/empty`, `/bytes?n=...`, `/echo-headers`, `/echo-query`,
  `/status?code=...`, `/redirect?to=...&status=...`, `/redirect-no-location`,
  `/redirect-chain?left=...&delay_ms=...`, `/loop`, `/large`, `/slow`, and
  `404` for everything else.
  """
  @behaviour Plug

  import Plug.Conn

  @doc "Starts the server on an ephemeral IPv4 loopback port under the test supervisor."
  def start do
    pid = start_bandit(:loopback)
    {:ok, {_ip, port}} = ThousandIsland.listener_info(pid)
    "http://127.0.0.1:#{port}"
  end

  @doc "Starts the server on an ephemeral IPv6 loopback port under the test supervisor."
  def start_ipv6 do
    pid = start_bandit({0, 0, 0, 0, 0, 0, 0, 1})
    {:ok, {_ip, port}} = ThousandIsland.listener_info(pid)
    "http://[::1]:#{port}"
  end

  defp start_bandit(ip) do
    ExUnit.Callbacks.start_supervised!(
      {Bandit, plug: __MODULE__, scheme: :http, ip: ip, port: 0, startup_log: false},
      id: {__MODULE__, ip, make_ref()}
    )
  end

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%{request_path: "/hello"} = conn, _opts) do
    conn
    |> put_resp_content_type("text/plain")
    |> send_resp(200, "hello world")
  end

  def call(%{request_path: "/empty"} = conn, _opts), do: send_resp(conn, 200, "")

  def call(%{request_path: "/bytes"} = conn, _opts) do
    conn = fetch_query_params(conn)
    n = String.to_integer(conn.query_params["n"] || "0")
    send_resp(conn, 200, :binary.copy("a", n))
  end

  def call(%{request_path: "/echo-headers"} = conn, _opts) do
    values =
      for name <- ["host", "user-agent", "accept", "x-api-key", "authorization", "cookie"] do
        "#{name}=#{conn |> get_req_header(name) |> List.first("")}"
      end

    conn
    |> put_resp_content_type("text/plain")
    |> send_resp(200, Enum.join(values, "|"))
  end

  def call(%{request_path: "/echo-query"} = conn, _opts) do
    conn
    |> put_resp_content_type("text/plain")
    |> send_resp(200, conn.query_string)
  end

  def call(%{request_path: "/status"} = conn, _opts) do
    conn = fetch_query_params(conn)
    code = String.to_integer(conn.query_params["code"] || "500")
    send_resp(conn, code, "")
  end

  def call(%{request_path: "/redirect"} = conn, _opts) do
    conn = fetch_query_params(conn)
    status = String.to_integer(conn.query_params["status"] || "302")
    conn |> put_resp_header("location", conn.query_params["to"]) |> send_resp(status, "")
  end

  def call(%{request_path: "/redirect-no-location"} = conn, _opts),
    do: send_resp(conn, 302, "")

  def call(%{request_path: "/redirect-chain"} = conn, _opts) do
    conn = fetch_query_params(conn)
    left = String.to_integer(conn.query_params["left"] || "0")
    delay_ms = String.to_integer(conn.query_params["delay_ms"] || "0")

    if delay_ms > 0 do
      receive do
      after
        delay_ms -> :ok
      end
    end

    if left > 0 do
      next = "/redirect-chain?left=#{left - 1}&delay_ms=#{delay_ms}"
      conn |> put_resp_header("location", next) |> send_resp(302, "")
    else
      send_resp(conn, 200, "done")
    end
  end

  def call(%{request_path: "/loop"} = conn, _opts) do
    conn |> put_resp_header("location", "/loop") |> send_resp(302, "")
  end

  def call(%{request_path: "/large"} = conn, _opts) do
    conn = send_chunked(conn, 200)

    Enum.reduce_while(1..100, conn, fn _, conn ->
      case chunk(conn, :binary.copy("x", 10_000)) do
        {:ok, conn} -> {:cont, conn}
        {:error, _} -> {:halt, conn}
      end
    end)
  end

  def call(%{request_path: "/slow"} = conn, _opts) do
    receive do
    after
      1_000 -> send_resp(conn, 200, "late")
    end
  end

  def call(conn, _opts), do: send_resp(conn, 404, "")
end
