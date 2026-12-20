# Contributing

Thanks for helping. Please read [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) first.

* Open an issue before large changes. Report security problems privately (see [SECURITY.md](SECURITY.md)), never in public issues.
* Keep changes small and tested: `make fmt vet test e2e` must pass. Add tests for security-sensitive code, protocol handling and permissions.
* No fake data, inert buttons, or unimplemented features presented as working. Mark planned work as planned in `docs/ROADMAP.md`.
* Never commit secrets, keys, or default credentials. Do not add dependencies without checking their license and necessity.
* Update documentation in the same pull request as the behavior it describes.
* By contributing you agree your contribution is licensed under the project license (AGPL-3.0). Do not submit code you do not have the right to license this way.
