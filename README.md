# Signing VISI messages

A proposal for signatures, timestamps, certificates and long-term validation in VISI 1.9, with a proof of concept that tests it against DSS, the EU reference validator.

- `visi-signing.typ`: the proposal (`template.typ`, `figures.typ` and `references.yml` belong to it)
- `poc/`: the proof of concept, with the [outcomes](poc/RESULTS.md) and a [10-minute demonstration](poc/README.md)

## Proposal to PDF

Needs [Typst](https://typst.app) 0.14 (`brew install typst`). The fonts come with Typst; the first run downloads the `cetz` package.

```sh
typst compile visi-signing.typ    # creates visi-signing.pdf
typst watch visi-signing.typ      # compiles again after each change
```

## Proof of concept

| Needed | For |
|---|---|
| .NET SDK 10.0.4xx, 10.0.405 or later (`brew install --cask dotnet-sdk@10`, or [download](https://dotnet.microsoft.com/download/dotnet/10.0)) | Everything. Includes ASP.NET Core; NuGet packages are downloaded during the first build. |
| Docker | The tests and `check.sh`, which run DSS. No Java needed. |
| `jq` | `check.sh` only |

```sh
cd poc                          # global.json selects the SDK
dotnet run --project src/Web    # http://localhost:5080
dotnet test tests               # all tests, one to three minutes
```

Keys, certificates and messages are created in `poc/data/` on first use. They are for demonstration only.
