defmodule SafeFetch.TestSite do
  @moduledoc """
  Loopback HTTP server used by `SafeFetchTest`.

  Serves `/hello`, `/echo-headers`, `/redirect?to=...`, `/loop`, `/large`,
  `/slow`, and `404` for everything else.
  """
  @behaviour Plug

  import Plug.Conn

  @doc "Starts the server on an ephemeral loopback port under the test supervisor."
  def start do
    pid =
      ExUnit.Callbacks.start_supervised!(
        {Bandit, plug: __MODULE__, scheme: :http, ip: :loopback, port: 0, startup_log: false}
      )

    {:ok, {_ip, port}} = ThousandIsland.listener_info(pid)
    "http://127.0.0.1:#{port}"
  end

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%{request_path: "/hello"} = conn, _opts) do
    conn
    |> put_resp_content_type("text/plain")
    |> send_resp(200, "hello world")
  end

  def call(%{request_path: "/echo-headers"} = conn, _opts) do
    user_agent = conn |> get_req_header("user-agent") |> List.first("")
    accept = conn |> get_req_header("accept") |> List.first("")

    conn
    |> put_resp_content_type("text/plain")
    |> send_resp(200, "user-agent=#{user_agent}|accept=#{accept}")
  end

  def call(%{request_path: "/redirect"} = conn, _opts) do
    conn = fetch_query_params(conn)
    conn |> put_resp_header("location", conn.query_params["to"]) |> send_resp(302, "")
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
