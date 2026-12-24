# OpenWrt procd publication fixture

`upstream.tar.base64` contains genuine OpenWrt main-branch `rc.common`,
`procd.sh` and `jshn.sh`, plus the minimal `functions.sh` and `service.sh`
stubs required by the isolated harness. The archive is pinned by its decoded
payload digest: `sha256 6beb1f2c7b418cf4735526950a71d4fd6a1e3e437bafd27f4fb666aeb262e678`.
The source revision is not recorded in this fixture, so the digest identifies
this exact payload but does not claim a particular upstream commit.
The `reload()` wrapper is unchanged
across OpenWrt 21.02, 22.03, 23.05, 24.10 and main. The archive keeps the three
payload-building files verbatim so the test exercises procd's actual JSON
builder and publisher without reformatting third-party source.

`ifstatus` and `jsonfilter` fixtures log each invocation and its arguments.
The tests check both logs on start and reload, including an alternate WAN
interface, so a helper swap or configuration regression cannot hide behind an
empty `ifstatus` log.

The test does not contact the router or start Xray. It proves the shape of
procd publication, not an upstream tunnel's health or a real power-cycle run.
