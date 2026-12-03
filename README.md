# parnoka

```
 ######   ######  ######    ######   ######  ##  ##    ######
 ##  ##   ##  ##  ##  ##    ##  ##   ##  ##  ##  ##    ##  ##
 ##  ##   ##  ##  ##  ##    ##  ##   ##  ##  ##  ##    ##  ##
#######  #######  #######  ###  ##  ###  ##  #######  #######
###      ###  ##  ###  ##  ###  ##  ###  ##  ###  ##  ###  ##
###      ###  ##  ###  ##  ###  ##  ###  ##  ###  ##  ###  ##     ##
###      ###  ##  ###  ##  ###  ##  #######  ###  ##  ###  ##     ##
```

"parno ka", makassar for "i'm scared".

![parnoka demo](docs/demo.gif)

a cli that audits your own privacy exposure on linux (ubuntu, debian, mint): network stack, dns leaks, public ip / ipv6 leaks, browser fingerprint. it only reads. it never changes your settings.

## install

```
uv sync
```

## usage

```
uv run parnoka              # stack, ip, dns checks
uv run parnoka --browser    # also check browser dns, webrtc, fingerprint
uv run parnoka stack        # who manages your network
uv run parnoka breach       # check a password against hibp
```

flags: `--json`, `--offline`, `--no-save`, `-v`, `--mask` (hide ip addresses, for demos and screenshots)

results are saved to `reports/` (local only, gitignored). fixes are in `reports/your_system_settings.parnoka`.

## tests

```
uv run pytest
```
