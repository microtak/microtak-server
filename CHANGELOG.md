# Changelog

## [0.18.2](https://github.com/microtak/microtak-server/compare/v0.18.1...v0.18.2) (2026-12-21)


### Bug Fixes

* **deps:** bump crates flagged by OSV-Scanner ([#31](https://github.com/microtak/microtak-server/issues/31)) ([39838f6](https://github.com/microtak/microtak-server/commit/39838f621914a2212a890c963902fc8f95c13cbe))

## [0.18.1](https://github.com/microtak/microtak-server/compare/v0.18.0...v0.18.1) (2026-11-02)


### Bug Fixes

* **packaging:** install.sh without arguments exited silently ([97adb86](https://github.com/microtak/microtak-server/commit/97adb869c6cd039762d6a02bf909e3af33e0a134))

## [0.18.0](https://github.com/microtak/microtak-server/compare/v0.17.0...v0.18.0) (2026-11-02)


### Features

* **packaging:** systemd install script with daily self-update ([b9457d5](https://github.com/microtak/microtak-server/commit/b9457d5ee85d8140c1d554f9e90db0af365aef83))

## [0.17.0](https://github.com/microtak/microtak-server/compare/v0.16.0...v0.17.0) (2026-11-02)


### Features

* **marti:** persistent per-device last-seen in clientEndPoints ([0d6c33a](https://github.com/microtak/microtak-server/commit/0d6c33ad1506257a15b1edd543c638075a83573a))

## [0.16.0](https://github.com/microtak/microtak-server/compare/v0.15.0...v0.16.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **streaming:** validate_client_uid now defaults to false (was true). Deployments that rely on the strict SA-uid check must set it explicitly.

### Features

* **streaming:** default validate_client_uid to off, matching official ([e2aa6eb](https://github.com/microtak/microtak-server/commit/e2aa6ebd1802d78f5873c1a0a46fe0e463fade7f))

## [0.15.0](https://github.com/microtak/microtak-server/compare/v0.14.0...v0.15.0) (2026-10-19)


### Features

* **datafeeds:** data feed management API ([c321a5d](https://github.com/microtak/microtak-server/commit/c321a5ddc5ec27bc795fa48f3832fd1e041d1924))
* **datafeeds:** listeners for streaming data feeds ([00ab538](https://github.com/microtak/microtak-server/commit/00ab5384d49554440733731ea0aca9e15702d2a2))
* **missions:** mission feeds ([7bcb893](https://github.com/microtak/microtak-server/commit/7bcb89307f8b4c3451b52759739840457c80a1a6))
* **profiles:** profile directories ([3227c2e](https://github.com/microtak/microtak-server/commit/3227c2e65ba1cfccc700db20d67a6474e8acffd6))


### Bug Fixes

* **marti:** routine client disconnects logged at debug, not warn ([f028438](https://github.com/microtak/microtak-server/commit/f028438eaacffb55cb7c34847ed128f4f7642e55))
* **sync:** PUT /sync/metadata/{hash}/{tool|MIMEType} ([96aa077](https://github.com/microtak/microtak-server/commit/96aa077edc61a871068d115c92f55fbd86d1caab))
* **transport:** drop connections to vanished clients after 60 s ([1c99d60](https://github.com/microtak/microtak-server/commit/1c99d60b6f97f9b3afd342ef6385ec1e465ba5f9))


### Performance

* **transport:** encode each message for TAK Protocol once, cache group lookups ([c160e7d](https://github.com/microtak/microtak-server/commit/c160e7de41df0bd64b8a16a34a631efe44fe0e45))

## [0.14.0](https://github.com/microtak/microtak-server/compare/v0.13.0...v0.14.0) (2026-10-18)


### Features

* **profiles:** device profiles as the official ProfileAPI ([1d45be6](https://github.com/microtak/microtak-server/commit/1d45be62ab6bf8ac794e77e3f2e80f78083d542a))

## [0.13.0](https://github.com/microtak/microtak-server/compare/v0.12.0...v0.13.0) (2026-10-18)


### ⚠ BREAKING CHANGES

* **streaming:** with the default, a client that enrolls with another clientUid than its SA uid is disconnected, e.g. CloudTAK (node-tak enrolls as '<username> (ETL)'). Set validate_client_uid = false for it.

### Features

* **streaming:** the official clientUid check replaces the uid binding ([80bcccc](https://github.com/microtak/microtak-server/commit/80bcccc57bb657060501896b44a4695010e76c8a))

## [0.12.0](https://github.com/microtak/microtak-server/compare/v0.11.4...v0.12.0) (2026-10-18)


### Features

* **streaming:** latest SA of reachable clients on connect ([c7406e8](https://github.com/microtak/microtak-server/commit/c7406e8eed094e08da284a9ea02aee8699b7c93a))
* **streaming:** latest SA on plain TCP too ([e47a732](https://github.com/microtak/microtak-server/commit/e47a732fc0cda255f63ae377e739d9df60c6c74b))

## [0.11.4](https://github.com/microtak/microtak-server/compare/v0.11.3...v0.11.4) (2026-10-18)


### Bug Fixes

* **registry:** a blocked identity releases its uid ([438dfe6](https://github.com/microtak/microtak-server/commit/438dfe6b8cab9ad029644bbb52c4fb50ac25469c))

## [0.11.3](https://github.com/microtak/microtak-server/compare/v0.11.2...v0.11.3) (2026-10-18)


### Bug Fixes

* **profiles:** enrollment and connection device profiles answer 204 ([31b2cfa](https://github.com/microtak/microtak-server/commit/31b2cfaf8567f0f49c67b90cd67dbcc6625d9b5e))

## [0.11.2](https://github.com/microtak/microtak-server/compare/v0.11.1...v0.11.2) (2026-10-18)


### Bug Fixes

* **enrollment:** signClient/v2 XML response as the official server sends it ([30a310f](https://github.com/microtak/microtak-server/commit/30a310f2e1fbba91a0e6583fa0f4244cc667d256))

## [0.11.1](https://github.com/microtak/microtak-server/compare/v0.11.0...v0.11.1) (2026-10-18)


### Bug Fixes

* **enrollment:** tls/config declares its namespaces ([65ca424](https://github.com/microtak/microtak-server/commit/65ca42438ce5bd75f1371a0fcb516437ddd1f72a))

## [0.11.0](https://github.com/microtak/microtak-server/compare/v0.10.0...v0.11.0) (2026-10-18)


### Features

* **cot:** GET /Marti/api/cot/xml/{uid} ([1126d01](https://github.com/microtak/microtak-server/commit/1126d01bc8cb4053eb48c6c0509a384375275fc0))
* **missions:** external mission data ([4c6827a](https://github.com/microtak/microtak-server/commit/4c6827ac532368043bcb92f604ee52aa20ebbcc2))
* **missions:** mission copy ([f287967](https://github.com/microtak/microtak-server/commit/f287967412fe2a831ef49869614546953f4d17a3))
* **missions:** mission map layers ([17c19ae](https://github.com/microtak/microtak-server/commit/17c19aea90fe7fc99c2c890da7f928d08addb714))
* **missions:** offline changes (changes.json) in package import ([3572135](https://github.com/microtak/microtak-server/commit/3572135418e50e70a3fe83792bfe38865e7419b0))
* **missions:** pagedmissions and missioncount ([d338d1d](https://github.com/microtak/microtak-server/commit/d338d1d5ebf7d8677c5faf99960969e4b07179f4))
* **missions:** send a mission to contacts ([79260e8](https://github.com/microtak/microtak-server/commit/79260e852a1746c7e7061e4437d99ca490301560))
* **security:** GET /Marti/api/security/isSecure ([48384cc](https://github.com/microtak/microtak-server/commit/48384cce1e5c54b4158533c85e4253be1c43a108))
* **transport:** TAK Protocol (streaming protobuf) ([4ff8bb9](https://github.com/microtak/microtak-server/commit/4ff8bb9fd589bd1565fe9ccdd8c10770e00f667a))


### Documentation

* roadmap after map layers, copy, send, offline changes ([6c6f186](https://github.com/microtak/microtak-server/commit/6c6f18675a88dc0dbff251949bae074987c8b496))
* roadmap: TAK Protocol done ([e488ec0](https://github.com/microtak/microtak-server/commit/e488ec0a4555d2aa1627a9175d0249593846144f))
* ROADMAP.md ([43f8410](https://github.com/microtak/microtak-server/commit/43f841036de01fe28b7fc97801325236dc55eec6))

## [0.10.0](https://github.com/microtak/microtak-server/compare/v0.9.0...v0.10.0) (2026-10-17)


### Features

* **files:** FileManagerApi list, get, head and metadata ([8adb2a8](https://github.com/microtak/microtak-server/commit/8adb2a8382753c6f0cf376b2ef71a6ba37b31eef))


### Bug Fixes

* **chart:** appVersion follows the release ([850f827](https://github.com/microtak/microtak-server/commit/850f82707c900f422420be1ec50b8b6ff474fc89))
* **chart:** release-please bumps appVersion by jsonpath ([81e364d](https://github.com/microtak/microtak-server/commit/81e364d5bf86fd40620beb70ce403f6df235306f))


### Documentation

* code coverage in the README ([1ea13c4](https://github.com/microtak/microtak-server/commit/1ea13c4be16c3ffb0f5a05a5f0c0fbc123d6402e))
* non-affiliation notice in the README ([f79a496](https://github.com/microtak/microtak-server/commit/f79a496d1aa7d4dd5a20fdaf2ba8a325968a5afa))

## [0.9.0](https://github.com/microtak/microtak-server/compare/v0.8.2...v0.9.0) (2026-10-17)


### ⚠ BREAKING CHANGES

* GET /Marti/api/resources/{hash} is admin-only and DELETE /Marti/sync/delete is refused, as on the official server.
* the old mission endpoints and their JSON are gone; missions created before (missions.log) are not migrated.
* /Marti/api/sync/missionupload and /Marti/api/sync/content are gone; use the official paths.

### Features

* /Marti/api/subscriptions/all ([9f9b9cd](https://github.com/microtak/microtak-server/commit/9f9b9cdbaf06b302b68db3841c76689102565b08))
* FileManagerApi delete and count ([5b8dc55](https://github.com/microtak/microtak-server/commit/5b8dc559dfc9ad46141ff8e1f0ff8602c3b355c6))
* mission archive and data package import ([a1e9b07](https://github.com/microtak/microtak-server/commit/a1e9b07a1efe23e76138220431a7998733f2a83e))
* official contacts and mission contacts ([e1c7a28](https://github.com/microtak/microtak-server/commit/e1c7a28c7937d1588505c954b1877da558bc40fe))
* official Enterprise Sync file APIs ([23d66e0](https://github.com/microtak/microtak-server/commit/23d66e013dcc188a82265ce30b6cf1fa50de7746))
* official Mission API ([b305882](https://github.com/microtak/microtak-server/commit/b30588242068f529333a881b33e515ebbb5ddbf5))
* official mission layers ([a5cce9e](https://github.com/microtak/microtak-server/commit/a5cce9e9a4ff96780a940fbe0a57f1ed2e7b3069))
* official mission notifications and streaming mission content ([7d46df5](https://github.com/microtak/microtak-server/commit/7d46df58e90b4d01c6f827e185a75b92aebac179))
* official URL authorization table ([b61d7ec](https://github.com/microtak/microtak-server/commit/b61d7eccb9f04a50357d0c04cbc29215ac08ebd6))


### Bug Fixes

* **deps:** zip 9.0.5 ([d320bf0](https://github.com/microtak/microtak-server/commit/d320bf02e6fd6dfbd7e7daaa920b0a0bd5602966))


### Documentation

* SECURITY.md, README for 0.9.0 ([90d4eb6](https://github.com/microtak/microtak-server/commit/90d4eb6bba663ddd440823dc6091cc0de4e0c914))
* the official Mission API replaces MicroTAK's own ([69e74b5](https://github.com/microtak/microtak-server/commit/69e74b59a5b43f9b0e75133ca6c4dea9d5a0262c))

## [0.8.2](https://github.com/microtak/microtak-server/compare/v0.8.1...v0.8.2) (2026-10-17)


### Bug Fixes

* **cot:** answer pings and consume control messages ([daa24fa](https://github.com/microtak/microtak-server/commit/daa24fa3320197abdb9b6a64f33d9d844cbf7e8f))

## [0.8.1](https://github.com/microtak/microtak-server/compare/v0.8.0...v0.8.1) (2026-10-17)


### Bug Fixes

* **oauth:** issue official RS256 access tokens ([0309cf6](https://github.com/microtak/microtak-server/commit/0309cf603142685e4dbc5bf3207ddc8d5e9c9091))

## [0.8.0](https://github.com/microtak/microtak-server/compare/v0.7.0...v0.8.0) (2026-10-17)


### Features

* **chart:** new server settings, enrollment certificate, metrics ([778c602](https://github.com/microtak/microtak-server/commit/778c6020a075ba806333455ae2a56421a4da97d7))
* Prometheus metrics endpoint ([ca8eaaf](https://github.com/microtak/microtak-server/commit/ca8eaaf5eecb99f7ba69a57468cf01b24904f1ea))
* PROXY protocol from trusted TCP proxies ([9e15789](https://github.com/microtak/microtak-server/commit/9e157893a92e09d398a332cd6269a72cf7bf07dc))
* revoke device certificates and block identities ([ac48ac5](https://github.com/microtak/microtak-server/commit/ac48ac54f6d625eb91f6da2f515bb946b10f3380))
* stream DataSync uploads and downloads, 100 MB upload limit ([3148622](https://github.com/microtak/microtak-server/commit/31486225908a162316c6f9361437b1bb0b7f1641))


### Bug Fixes

* **deps:** bump quick-xml to 0.41 and rustls to 0.23.46 ([1135017](https://github.com/microtak/microtak-server/commit/1135017083fd8f69825cdaaf35e0e96d81ec77ea))
* groups responses carry the official envelope's nodeId ([02ac30e](https://github.com/microtak/microtak-server/commit/02ac30ef6596cfc10730fac805ecb7a9d8379744))
* official certificate admin API instead of own device routes ([62a330a](https://github.com/microtak/microtak-server/commit/62a330a29b7ddfffb19ad50db0127db5e2e2536a))
* **transport:** handshake timeouts and connection limits on every listener ([9b59b8e](https://github.com/microtak/microtak-server/commit/9b59b8ea1a659026a2b55ba14dd0e271b7eaaa0b))
* **transport:** resume the terminator scan instead of rescanning the buffer ([26542cd](https://github.com/microtak/microtak-server/commit/26542cd4d48a5f20f951cbcfba31dbd536bc6410))
* write the CA private key owner-only ([6338e37](https://github.com/microtak/microtak-server/commit/6338e3749084be85885de5f770313c7d88074b59))

## [0.7.0](https://github.com/microtak/microtak-server/compare/v0.6.0...v0.7.0) (2026-09-29)


### ⚠ BREAKING CHANGES

* missions are no longer visible to every authenticated caller -- only to identities sharing one of the mission's groups (every existing mission and identity is in __ANON__, so nothing changes until groups are configured). The Subscriber role name serialises unchanged; a new "readonly_subscriber" role value may appear in mission JSON.
* events without a <contact callsign endpoint> no longer bind a device's uid; events impersonating another device are dropped instead of disconnecting the sender.
* the enrollment port no longer accepts plain HTTP; clients and tools must use https:// (microtak-admin-cli enroll needs --ca for a server using its own CA). A reverse proxy in front of 8446 must connect to it over HTTPS.
* enrollment_mode = "auto" no longer accepts enrollments before the admin has enrolled; the admin device must enroll with the bootstrap token from data_dir/bootstrap-token. admin_common_name now defaults to "admin". An existing identity can no longer be re-enrolled with an invite token or in Open mode. The plain-TCP relay (8087) must be enabled explicitly with plain_tcp_enabled = true.

### Features

* groups (channels) and group-scoped missions, mirroring the official TAK Server ([#11](https://github.com/microtak/microtak-server/issues/11)) ([15e437c](https://github.com/microtak/microtak-server/commit/15e437ca8e753349a6284102d80a1d70d9bacc2d))
* serve enrollment over TLS only, with certificates that fit grid-down ([#8](https://github.com/microtak/microtak-server/issues/8)) ([2730821](https://github.com/microtak/microtak-server/commit/2730821efcee44c4e8e63a841cc90be517e4facd))
* standard QR enrollment -- tokens as Basic password, bound to a device name ([#9](https://github.com/microtak/microtak-server/issues/9)) ([64471ec](https://github.com/microtak/microtak-server/commit/64471ecd39f8a4831730956934fd60f97e826f23))


### Bug Fixes

* bind only a device's own SA; relay chat and markers intact ([#10](https://github.com/microtak/microtak-server/issues/10)) ([5ee00f5](https://github.com/microtak/microtak-server/commit/5ee00f53b81985dcfa5258a56f5a98f3dd4f5895))
* close enrollment identity takeover and CA-issuance holes ([#6](https://github.com/microtak/microtak-server/issues/6)) ([f653a10](https://github.com/microtak/microtak-server/commit/f653a10d271839eb736c0621057c9401dff955f2))

## [0.6.0](https://github.com/microtak/microtak-server/compare/v0.5.0...v0.6.0) (2026-09-24)


### Features

* add certificate authority and mTLS transport ([ee9dba9](https://github.com/microtak/microtak-server/commit/ee9dba9bee5d642d371dd5c7e87614d09f8763df))
* add device registry and Marti certificate enrollment endpoint ([0a36cc1](https://github.com/microtak/microtak-server/commit/0a36cc1eb4208cd113d3ed3058dc099bbf690858))
* add mission (Data Sync) metadata store and HTTP API ([43048a9](https://github.com/microtak/microtak-server/commit/43048a9acb1131561fc72dab8fcfd2ba9bd66084))
* add optional TOML config file ([3762660](https://github.com/microtak/microtak-server/commit/37626607d0b328f80a091235b34cac7a2df58736))
* assemble full server and make edgetakd functional ([e69f00d](https://github.com/microtak/microtak-server/commit/e69f00d76aa9c1cfb6a66a9dde686568996d8972))
* **backup:** add periodic local + offsite backup ([683f64d](https://github.com/microtak/microtak-server/commit/683f64d035e0de8725f93feb8183e063709fe2d1))
* close TC-MARTI-10 -- mTLS-authenticate the missions API ([83af5fe](https://github.com/microtak/microtak-server/commit/83af5fef16135602122bb56d07bc5906ee6c3126))
* **cot:** model detail sub-elements (contact, GeoChat, addressing) ([8390756](https://github.com/microtak/microtak-server/commit/8390756ff4dcf6c5820c7089cc1d0ac090d8aaaf))
* **deploy:** add Dockerfile, docker-compose.yml, and a Helm chart ([076de19](https://github.com/microtak/microtak-server/commit/076de197dbc891cffbb1701de763899140cb124e))
* **deploy:** make docker-compose ports/domain configurable via .env ([d35f4c8](https://github.com/microtak/microtak-server/commit/d35f4c848a12fed35973283ad5511fa70bb15fc2))
* **enrollment:** add opt-in enrollment invite tokens and admin API ([affcc6c](https://github.com/microtak/microtak-server/commit/affcc6c892fd075be919700fbcbeb5a835b194db))
* **enrollment:** switch enrollment gating to Auto/Open, secure by default ([669a894](https://github.com/microtak/microtak-server/commit/669a89421940839fdd3e44a76a5ad5d05363d910))
* initial CoT event model with tests ([0255f96](https://github.com/microtak/microtak-server/commit/0255f9614d9df42a2690a9bd7e2635ac27020955))
* **marti:** enforce identity binding on the missions API ([07d2da8](https://github.com/microtak/microtak-server/commit/07d2da84de78752dc91a1bd12219cf08fc405ded))
* **marti:** implement clientEndPoints backed by live connections ([27ed981](https://github.com/microtak/microtak-server/commit/27ed981c0792ea83dcc75ab99427a60b45b9f239))
* **marti:** implement DataSync file content storage ([aab81a7](https://github.com/microtak/microtak-server/commit/aab81a74051f32376e3769d575bbe18391a1fe87))
* **missions:** add MISSION_OWNER/SUBSCRIBER-style roles ([c7018d2](https://github.com/microtak/microtak-server/commit/c7018d27cfa6d3c7c92b6f7dc0e38aef86de6f0f))
* **nix:** add flake.nix with a NixOS module ([530292c](https://github.com/microtak/microtak-server/commit/530292c6b080b8a26f22eef431f8ba30bbc041cd))
* persist CA, device registry, and mission store across restarts ([e76261e](https://github.com/microtak/microtak-server/commit/e76261ec78853e93e89652e97d63770982da1622))
* real TAK-Server/CloudTAK wire compatibility (OAuth login, discovery endpoints) ([0f3bbf5](https://github.com/microtak/microtak-server/commit/0f3bbf53d8b6efcc4304dc6596a2043d94e91d8b))
* **transport:** add CoT stream decoder and plain-TCP relay ([6bb39a3](https://github.com/microtak/microtak-server/commit/6bb39a3197e2680a4e7a908307f2e3834629e90d))
* **transport:** route GeoChat individual and team addressing ([4be1706](https://github.com/microtak/microtak-server/commit/4be17065f8955a4c6dfe108e179218c328973eab))
* **transport:** wire device registry into mTLS transport ([e7a34be](https://github.com/microtak/microtak-server/commit/e7a34be5d932c5664ed5c52398504d0a6a21ab4e))


### Bug Fixes

* **ci:** chain Docker publish from release-please via workflow_call ([1bed781](https://github.com/microtak/microtak-server/commit/1bed781c4011f00b0777aa5047690fa4c819a692))
* **transport:** share one broadcast bus between plain-TCP and mTLS relays ([95a076d](https://github.com/microtak/microtak-server/commit/95a076d5dbc87d3829b4854a3111ffdc22e382d9))


### Refactoring

* **deploy:** rename Docker/Helm artifacts to MicroTAK ([dba6005](https://github.com/microtak/microtak-server/commit/dba60054619f1a7485b8aac6dd8461c87d7be9d8))
* **marti:** generalize enrollment's HTTP listener ([4b1d412](https://github.com/microtak/microtak-server/commit/4b1d412763a1d0a31bea226c9ed2ce162992fe76))
* persist device registry and mission store as event logs ([37d4864](https://github.com/microtak/microtak-server/commit/37d4864989cad69cc4a23b74141dcf5774530ce1))
* prepare pki and enrollment for full server assembly ([210765e](https://github.com/microtak/microtak-server/commit/210765e1daa5f9b59e1968e1c4276ad33fd70578))
* rename project from EdgeTAK to MicroTAK (microtak-server) ([e351ef7](https://github.com/microtak/microtak-server/commit/e351ef7536d7c6f324027cbcc7c40059171d57ef))
* share CN extraction, inject PeerIdentity into Marti API requests ([45cb890](https://github.com/microtak/microtak-server/commit/45cb89011f1d4c26d68d668f9ef8eef34e9c4120))


### Documentation

* add architecture and test-plan documentation ([a63e0e9](https://github.com/microtak/microtak-server/commit/a63e0e9a827028f2e75ed4432a18a4fb18461c33))
* add the MicroTAK ecosystem packaging plan (apt, Nix, AUR) ([e4d0b04](https://github.com/microtak/microtak-server/commit/e4d0b04d659542bb6a85d8005fa05b0a68a65b49))
* document app assembly, hub fix, and E2E suite ([4c72e4e](https://github.com/microtak/microtak-server/commit/4c72e4ecbd9c80026b0a82497478a8c26a01cefb))
* document mission (Data Sync) API and its unauthenticated-HTTP gap ([7088f6b](https://github.com/microtak/microtak-server/commit/7088f6bab45a364ea21d5be909a9696c0cbdc5e3))
* log user/device mgmt, backup, packaging, and web client roadmap items ([ab575bb](https://github.com/microtak/microtak-server/commit/ab575bbaef8229645cb77bf4655d0db89f2fab01))
* mark transport/TLS/enrollment test cases as implemented ([04cfd46](https://github.com/microtak/microtak-server/commit/04cfd4680a0a9e749cd37e6971fe16063669dde8))
* **readme:** add system requirements section ([5a72ab5](https://github.com/microtak/microtak-server/commit/5a72ab533822462643a7c0cb13c6d30d5b4b2535))
* **readme:** rewrite for humans, not as a status log ([3e474fd](https://github.com/microtak/microtak-server/commit/3e474fd8527d37d397029f7c8a992592a9e98336))
* record backup implementation and add TEST-PLAN §14 ([2e7f148](https://github.com/microtak/microtak-server/commit/2e7f148e4bf3bc5ae108f17941d1d8dfd1d1c428))
* record clientEndPoints (TC-MARTI-09) closure ([03bc60a](https://github.com/microtak/microtak-server/commit/03bc60ab273cfc20c57496f5faf6f6ba6433892a))
* record DataSync content storage (TC-MARTI-07/08) closure ([bdcbd1a](https://github.com/microtak/microtak-server/commit/bdcbd1a1cc8da68a9c3ce29c1c34aaf691ab1538))
* record enrollment lockdown / admin API design and test catalog ([e25a400](https://github.com/microtak/microtak-server/commit/e25a400366baf0346e8b98b3c1dde125bcd08095))
* record measured resource requirements (100 clients, Pi Zero) ([4efa74c](https://github.com/microtak/microtak-server/commit/4efa74c23eba17e81753910e2f0c0bf92fa5e853))
* record microtak-server/microtak-sync/microtak-node project split ([fdcb4fd](https://github.com/microtak/microtak-server/commit/fdcb4fd2c3a254719a879e4fe58976aa13b0f60e))
* record mission roles (Owner/Subscriber) design and test catalog ([a4aa3b8](https://github.com/microtak/microtak-server/commit/a4aa3b8460d5a4dda3f4a101f82da58634fdf9ce))
* record persistence, config file, and Reticulum mesh-sync research finding ([8ad495c](https://github.com/microtak/microtak-server/commit/8ad495c32f19e1ed8d7e7befc419478a50e9e141))
* record radio/protocol bridge integration pattern decision ([98bf662](https://github.com/microtak/microtak-server/commit/98bf662ce4bce4cc28c0b4de34d69c36d8819069))
* record TC-MARTI-10 closure (missions API now mTLS-authenticated) ([1b3c03b](https://github.com/microtak/microtak-server/commit/1b3c03ba33b4c5c9a3376cb6b853e2724299f4c9))
* record test-suite red-team review findings ([8077037](https://github.com/microtak/microtak-server/commit/8077037c59f7a5253e268433ee19c341839a4ccb))
* resolve the Reticulum Rust-integration open question ([5bf1b40](https://github.com/microtak/microtak-server/commit/5bf1b403852be83262ff7bcadc97cb460710a816))
* update test plan for registry/enrollment, deprioritize web client ([223dcab](https://github.com/microtak/microtak-server/commit/223dcab8f5c0311bb3baf5c7a9ad356776ae7080))

## [0.5.0](https://github.com/microtak/microtak-server/compare/v0.4.0...v0.5.0) (2026-09-23)


### Features

* **enrollment:** switch enrollment gating to Auto/Open, secure by default ([307e631](https://github.com/microtak/microtak-server/commit/307e631357ff0facd4600051ab55a5f18d3e42a7))
* **nix:** add flake.nix with a NixOS module ([905424c](https://github.com/microtak/microtak-server/commit/905424c54a44e2b29a847d54e9389093d2d8fe9d))


### Documentation

* add the MicroTAK ecosystem packaging plan (apt, Nix, AUR) ([eea5f75](https://github.com/microtak/microtak-server/commit/eea5f75958203215a8f78299e6abd729654bed3b))
* **readme:** add system requirements section ([168392e](https://github.com/microtak/microtak-server/commit/168392e88b8279a3f717cf92854efab39964692b))
* **readme:** rewrite for humans, not as a status log ([92e01d3](https://github.com/microtak/microtak-server/commit/92e01d3f71d9088c952ffc6cfb4722b44242de93))

## [0.4.0](https://github.com/microtak/microtak-server/compare/v0.3.0...v0.4.0) (2026-09-23)


### Features

* **enrollment:** add opt-in enrollment invite tokens and admin API ([f052cc6](https://github.com/microtak/microtak-server/commit/f052cc66d1ec0b1cdf3c57f0d25151e47310244f))
* **missions:** add MISSION_OWNER/SUBSCRIBER-style roles ([54e09dd](https://github.com/microtak/microtak-server/commit/54e09dda49bd8343edb21779e2ef9778dd59aaa5))


### Documentation

* record enrollment lockdown / admin API design and test catalog ([19312bf](https://github.com/microtak/microtak-server/commit/19312bf003e366751e025fd95ee09a8c34a532e5))
* record measured resource requirements (100 clients, Pi Zero) ([8bd1965](https://github.com/microtak/microtak-server/commit/8bd196587d6f9f209220897bce3cb3ab0cf38009))
* record mission roles (Owner/Subscriber) design and test catalog ([72bc2b5](https://github.com/microtak/microtak-server/commit/72bc2b5de6f98aa4e7b1fe50e074ca88bb1529f3))

## [0.3.0](https://github.com/microtak/microtak-server/compare/v0.2.0...v0.3.0) (2026-09-23)


### Features

* add certificate authority and mTLS transport ([ee9dba9](https://github.com/microtak/microtak-server/commit/ee9dba9bee5d642d371dd5c7e87614d09f8763df))
* add device registry and Marti certificate enrollment endpoint ([0a36cc1](https://github.com/microtak/microtak-server/commit/0a36cc1eb4208cd113d3ed3058dc099bbf690858))
* add mission (Data Sync) metadata store and HTTP API ([43048a9](https://github.com/microtak/microtak-server/commit/43048a9acb1131561fc72dab8fcfd2ba9bd66084))
* add optional TOML config file ([3762660](https://github.com/microtak/microtak-server/commit/37626607d0b328f80a091235b34cac7a2df58736))
* assemble full server and make edgetakd functional ([e69f00d](https://github.com/microtak/microtak-server/commit/e69f00d76aa9c1cfb6a66a9dde686568996d8972))
* **backup:** add periodic local + offsite backup ([683f64d](https://github.com/microtak/microtak-server/commit/683f64d035e0de8725f93feb8183e063709fe2d1))
* close TC-MARTI-10 -- mTLS-authenticate the missions API ([83af5fe](https://github.com/microtak/microtak-server/commit/83af5fef16135602122bb56d07bc5906ee6c3126))
* **cot:** model detail sub-elements (contact, GeoChat, addressing) ([8390756](https://github.com/microtak/microtak-server/commit/8390756ff4dcf6c5820c7089cc1d0ac090d8aaaf))
* **deploy:** add Dockerfile, docker-compose.yml, and a Helm chart ([076de19](https://github.com/microtak/microtak-server/commit/076de197dbc891cffbb1701de763899140cb124e))
* initial CoT event model with tests ([0255f96](https://github.com/microtak/microtak-server/commit/0255f9614d9df42a2690a9bd7e2635ac27020955))
* **marti:** enforce identity binding on the missions API ([07d2da8](https://github.com/microtak/microtak-server/commit/07d2da84de78752dc91a1bd12219cf08fc405ded))
* **marti:** implement clientEndPoints backed by live connections ([27ed981](https://github.com/microtak/microtak-server/commit/27ed981c0792ea83dcc75ab99427a60b45b9f239))
* **marti:** implement DataSync file content storage ([aab81a7](https://github.com/microtak/microtak-server/commit/aab81a74051f32376e3769d575bbe18391a1fe87))
* persist CA, device registry, and mission store across restarts ([e76261e](https://github.com/microtak/microtak-server/commit/e76261ec78853e93e89652e97d63770982da1622))
* **transport:** add CoT stream decoder and plain-TCP relay ([6bb39a3](https://github.com/microtak/microtak-server/commit/6bb39a3197e2680a4e7a908307f2e3834629e90d))
* **transport:** route GeoChat individual and team addressing ([4be1706](https://github.com/microtak/microtak-server/commit/4be17065f8955a4c6dfe108e179218c328973eab))
* **transport:** wire device registry into mTLS transport ([e7a34be](https://github.com/microtak/microtak-server/commit/e7a34be5d932c5664ed5c52398504d0a6a21ab4e))


### Bug Fixes

* **ci:** chain Docker publish from release-please via workflow_call ([e81bf14](https://github.com/microtak/microtak-server/commit/e81bf1409b8eefc4c7d9958db1883aa6a902fac8))
* **transport:** share one broadcast bus between plain-TCP and mTLS relays ([95a076d](https://github.com/microtak/microtak-server/commit/95a076d5dbc87d3829b4854a3111ffdc22e382d9))


### Refactoring

* **deploy:** rename Docker/Helm artifacts to MicroTAK ([dba6005](https://github.com/microtak/microtak-server/commit/dba60054619f1a7485b8aac6dd8461c87d7be9d8))
* **marti:** generalize enrollment's HTTP listener ([4b1d412](https://github.com/microtak/microtak-server/commit/4b1d412763a1d0a31bea226c9ed2ce162992fe76))
* persist device registry and mission store as event logs ([37d4864](https://github.com/microtak/microtak-server/commit/37d4864989cad69cc4a23b74141dcf5774530ce1))
* prepare pki and enrollment for full server assembly ([210765e](https://github.com/microtak/microtak-server/commit/210765e1daa5f9b59e1968e1c4276ad33fd70578))
* rename project from EdgeTAK to MicroTAK (microtak-server) ([e351ef7](https://github.com/microtak/microtak-server/commit/e351ef7536d7c6f324027cbcc7c40059171d57ef))
* share CN extraction, inject PeerIdentity into Marti API requests ([45cb890](https://github.com/microtak/microtak-server/commit/45cb89011f1d4c26d68d668f9ef8eef34e9c4120))


### Documentation

* add architecture and test-plan documentation ([a63e0e9](https://github.com/microtak/microtak-server/commit/a63e0e9a827028f2e75ed4432a18a4fb18461c33))
* document app assembly, hub fix, and E2E suite ([4c72e4e](https://github.com/microtak/microtak-server/commit/4c72e4ecbd9c80026b0a82497478a8c26a01cefb))
* document mission (Data Sync) API and its unauthenticated-HTTP gap ([7088f6b](https://github.com/microtak/microtak-server/commit/7088f6bab45a364ea21d5be909a9696c0cbdc5e3))
* log user/device mgmt, backup, packaging, and web client roadmap items ([ab575bb](https://github.com/microtak/microtak-server/commit/ab575bbaef8229645cb77bf4655d0db89f2fab01))
* mark transport/TLS/enrollment test cases as implemented ([04cfd46](https://github.com/microtak/microtak-server/commit/04cfd4680a0a9e749cd37e6971fe16063669dde8))
* record backup implementation and add TEST-PLAN §14 ([2e7f148](https://github.com/microtak/microtak-server/commit/2e7f148e4bf3bc5ae108f17941d1d8dfd1d1c428))
* record clientEndPoints (TC-MARTI-09) closure ([03bc60a](https://github.com/microtak/microtak-server/commit/03bc60ab273cfc20c57496f5faf6f6ba6433892a))
* record DataSync content storage (TC-MARTI-07/08) closure ([bdcbd1a](https://github.com/microtak/microtak-server/commit/bdcbd1a1cc8da68a9c3ce29c1c34aaf691ab1538))
* record microtak-server/microtak-sync/microtak-node project split ([fdcb4fd](https://github.com/microtak/microtak-server/commit/fdcb4fd2c3a254719a879e4fe58976aa13b0f60e))
* record persistence, config file, and Reticulum mesh-sync research finding ([8ad495c](https://github.com/microtak/microtak-server/commit/8ad495c32f19e1ed8d7e7befc419478a50e9e141))
* record radio/protocol bridge integration pattern decision ([98bf662](https://github.com/microtak/microtak-server/commit/98bf662ce4bce4cc28c0b4de34d69c36d8819069))
* record TC-MARTI-10 closure (missions API now mTLS-authenticated) ([1b3c03b](https://github.com/microtak/microtak-server/commit/1b3c03ba33b4c5c9a3376cb6b853e2724299f4c9))
* record test-suite red-team review findings ([8077037](https://github.com/microtak/microtak-server/commit/8077037c59f7a5253e268433ee19c341839a4ccb))
* resolve the Reticulum Rust-integration open question ([5bf1b40](https://github.com/microtak/microtak-server/commit/5bf1b403852be83262ff7bcadc97cb460710a816))
* update test plan for registry/enrollment, deprioritize web client ([223dcab](https://github.com/microtak/microtak-server/commit/223dcab8f5c0311bb3baf5c7a9ad356776ae7080))

## [0.2.0](https://github.com/microtak/microtak-server/compare/microtak-server-v0.1.0...microtak-server-v0.2.0) (2026-09-23)


### Features

* add certificate authority and mTLS transport ([ee9dba9](https://github.com/microtak/microtak-server/commit/ee9dba9bee5d642d371dd5c7e87614d09f8763df))
* add device registry and Marti certificate enrollment endpoint ([0a36cc1](https://github.com/microtak/microtak-server/commit/0a36cc1eb4208cd113d3ed3058dc099bbf690858))
* add mission (Data Sync) metadata store and HTTP API ([43048a9](https://github.com/microtak/microtak-server/commit/43048a9acb1131561fc72dab8fcfd2ba9bd66084))
* add optional TOML config file ([3762660](https://github.com/microtak/microtak-server/commit/37626607d0b328f80a091235b34cac7a2df58736))
* assemble full server and make edgetakd functional ([e69f00d](https://github.com/microtak/microtak-server/commit/e69f00d76aa9c1cfb6a66a9dde686568996d8972))
* **backup:** add periodic local + offsite backup ([683f64d](https://github.com/microtak/microtak-server/commit/683f64d035e0de8725f93feb8183e063709fe2d1))
* close TC-MARTI-10 -- mTLS-authenticate the missions API ([83af5fe](https://github.com/microtak/microtak-server/commit/83af5fef16135602122bb56d07bc5906ee6c3126))
* **cot:** model detail sub-elements (contact, GeoChat, addressing) ([8390756](https://github.com/microtak/microtak-server/commit/8390756ff4dcf6c5820c7089cc1d0ac090d8aaaf))
* **deploy:** add Dockerfile, docker-compose.yml, and a Helm chart ([076de19](https://github.com/microtak/microtak-server/commit/076de197dbc891cffbb1701de763899140cb124e))
* initial CoT event model with tests ([0255f96](https://github.com/microtak/microtak-server/commit/0255f9614d9df42a2690a9bd7e2635ac27020955))
* **marti:** enforce identity binding on the missions API ([07d2da8](https://github.com/microtak/microtak-server/commit/07d2da84de78752dc91a1bd12219cf08fc405ded))
* **marti:** implement clientEndPoints backed by live connections ([27ed981](https://github.com/microtak/microtak-server/commit/27ed981c0792ea83dcc75ab99427a60b45b9f239))
* **marti:** implement DataSync file content storage ([aab81a7](https://github.com/microtak/microtak-server/commit/aab81a74051f32376e3769d575bbe18391a1fe87))
* persist CA, device registry, and mission store across restarts ([e76261e](https://github.com/microtak/microtak-server/commit/e76261ec78853e93e89652e97d63770982da1622))
* **transport:** add CoT stream decoder and plain-TCP relay ([6bb39a3](https://github.com/microtak/microtak-server/commit/6bb39a3197e2680a4e7a908307f2e3834629e90d))
* **transport:** route GeoChat individual and team addressing ([4be1706](https://github.com/microtak/microtak-server/commit/4be17065f8955a4c6dfe108e179218c328973eab))
* **transport:** wire device registry into mTLS transport ([e7a34be](https://github.com/microtak/microtak-server/commit/e7a34be5d932c5664ed5c52398504d0a6a21ab4e))


### Bug Fixes

* **transport:** share one broadcast bus between plain-TCP and mTLS relays ([95a076d](https://github.com/microtak/microtak-server/commit/95a076d5dbc87d3829b4854a3111ffdc22e382d9))


### Refactoring

* **deploy:** rename Docker/Helm artifacts to MicroTAK ([dba6005](https://github.com/microtak/microtak-server/commit/dba60054619f1a7485b8aac6dd8461c87d7be9d8))
* **marti:** generalize enrollment's HTTP listener ([4b1d412](https://github.com/microtak/microtak-server/commit/4b1d412763a1d0a31bea226c9ed2ce162992fe76))
* persist device registry and mission store as event logs ([37d4864](https://github.com/microtak/microtak-server/commit/37d4864989cad69cc4a23b74141dcf5774530ce1))
* prepare pki and enrollment for full server assembly ([210765e](https://github.com/microtak/microtak-server/commit/210765e1daa5f9b59e1968e1c4276ad33fd70578))
* rename project from EdgeTAK to MicroTAK (microtak-server) ([e351ef7](https://github.com/microtak/microtak-server/commit/e351ef7536d7c6f324027cbcc7c40059171d57ef))
* share CN extraction, inject PeerIdentity into Marti API requests ([45cb890](https://github.com/microtak/microtak-server/commit/45cb89011f1d4c26d68d668f9ef8eef34e9c4120))


### Documentation

* add architecture and test-plan documentation ([a63e0e9](https://github.com/microtak/microtak-server/commit/a63e0e9a827028f2e75ed4432a18a4fb18461c33))
* document app assembly, hub fix, and E2E suite ([4c72e4e](https://github.com/microtak/microtak-server/commit/4c72e4ecbd9c80026b0a82497478a8c26a01cefb))
* document mission (Data Sync) API and its unauthenticated-HTTP gap ([7088f6b](https://github.com/microtak/microtak-server/commit/7088f6bab45a364ea21d5be909a9696c0cbdc5e3))
* log user/device mgmt, backup, packaging, and web client roadmap items ([ab575bb](https://github.com/microtak/microtak-server/commit/ab575bbaef8229645cb77bf4655d0db89f2fab01))
* mark transport/TLS/enrollment test cases as implemented ([04cfd46](https://github.com/microtak/microtak-server/commit/04cfd4680a0a9e749cd37e6971fe16063669dde8))
* record backup implementation and add TEST-PLAN §14 ([2e7f148](https://github.com/microtak/microtak-server/commit/2e7f148e4bf3bc5ae108f17941d1d8dfd1d1c428))
* record clientEndPoints (TC-MARTI-09) closure ([03bc60a](https://github.com/microtak/microtak-server/commit/03bc60ab273cfc20c57496f5faf6f6ba6433892a))
* record DataSync content storage (TC-MARTI-07/08) closure ([bdcbd1a](https://github.com/microtak/microtak-server/commit/bdcbd1a1cc8da68a9c3ce29c1c34aaf691ab1538))
* record microtak-server/microtak-sync/microtak-node project split ([fdcb4fd](https://github.com/microtak/microtak-server/commit/fdcb4fd2c3a254719a879e4fe58976aa13b0f60e))
* record persistence, config file, and Reticulum mesh-sync research finding ([8ad495c](https://github.com/microtak/microtak-server/commit/8ad495c32f19e1ed8d7e7befc419478a50e9e141))
* record radio/protocol bridge integration pattern decision ([98bf662](https://github.com/microtak/microtak-server/commit/98bf662ce4bce4cc28c0b4de34d69c36d8819069))
* record TC-MARTI-10 closure (missions API now mTLS-authenticated) ([1b3c03b](https://github.com/microtak/microtak-server/commit/1b3c03ba33b4c5c9a3376cb6b853e2724299f4c9))
* record test-suite red-team review findings ([8077037](https://github.com/microtak/microtak-server/commit/8077037c59f7a5253e268433ee19c341839a4ccb))
* resolve the Reticulum Rust-integration open question ([5bf1b40](https://github.com/microtak/microtak-server/commit/5bf1b403852be83262ff7bcadc97cb460710a816))
* update test plan for registry/enrollment, deprioritize web client ([223dcab](https://github.com/microtak/microtak-server/commit/223dcab8f5c0311bb3baf5c7a9ad356776ae7080))
