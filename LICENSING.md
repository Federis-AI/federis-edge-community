# Federis Edge 0.1.0 Licensing

First-party Federis Edge SDK source code is copyright **AI Arsenal Private Limited** and is **source-available** (not OSI-approved open source). It carries no runtime license activation, telemetry, or mandatory backend.

## License Structure

First-party code is governed by the unmodified [PolyForm Small Business License 1.0.0](LICENSE) (`SPDX: PolyForm-Small-Business-1.0.0`), supplemented by [Additional Personal and Independent Developer Permissions](ADDITIONAL_PERMISSIONS.md):

- **Qualifying small businesses:** May use the SDK free of charge under the terms of [LICENSE](LICENSE).
- **Personal & independent developer use:** Natural persons may use, study, test, and build hobby or personal non-business projects under [ADDITIONAL_PERMISSIONS.md](ADDITIONAL_PERMISSIONS.md).
- **Non-qualifying enterprise & commercial use:** Organizations outside the PolyForm Small Business threshold—including pilots, consulting, OEM integration, or internal business use—require a separate executed commercial agreement from AI Arsenal Private Limited (including when using `core` alone). Contact **contact@federis.in** before use outside the community grants.

## Distribution Requirements

- Preserve both [LICENSE](LICENSE), [ADDITIONAL_PERMISSIONS.md](ADDITIONAL_PERMISSIONS.md), [NOTICE](NOTICE), and applicable third-party notices when redistributing copies of SDK material.
- Each downstream user must independently qualify under the grants or hold applicable commercial rights.
- Previously granted valid rights under prior releases are not revoked.

## Third-Party Runtimes & Models

Third-party libraries and upstream tools retain their own separate licenses—see [third-party/README.md](third-party/README.md). Federis Edge does **not** include, clear, or grant rights for native inference engines (such as `llama.cpp`, LiteRT, ML Kit, or MLX) or model weights. Host applications must obtain and clear compatible runtimes and model terms independently.
