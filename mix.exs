defmodule SafeFetch.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/l-vincent-l/safe_fetch"

  def project do
    [
      app: :safe_fetch,
      version: @version,
      elixir: "~> 1.17",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      name: "SafeFetch",
      description:
        "SSRF-safe HTTP/HTTPS downloader built on Mint with DNS pinning, private-IP blocking, redirect checks, and strict size/time limits.",
      source_url: @source_url,
      homepage_url: @source_url,
      docs: docs(),
      package: package()
    ]
  end

  def application do
    [
      extra_applications: []
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url},
      files: ~w(lib .formatter.exs mix.exs README.md LICENSE)
    ]
  end

  defp docs do
    [
      main: "SafeFetch",
      source_ref: "v#{@version}",
      extras: ["README.md", "LICENSE"]
    ]
  end

  defp deps do
    [
      {:mint, ">= 1.6.1 and < 2.0.0"},
      {:bandit, "~> 1.5", only: :test},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false}
    ]
  end
end
