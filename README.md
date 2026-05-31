Rendering Engine Hackability Probe performs a variety of tests to discover what the unknown rendering engine supports. To use it simply extract it to your web server and visit the url in the rendering engine you want to test. The more successful probes you get the more likely the target engine is vulnerable to attack.

For further information, please refer to the whitepaper at [https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface](https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface)

You can find a public demo here: https://portswigger-labs.net/hackability/

## Python served application

This repository also includes a dependency-free Python server that mirrors the original PHP routes and serves the existing probe assets.

### Usage

Start the app with Python 3:

```sh
python3 app.py --host 127.0.0.1 --port 8000
```

Then open:

- `http://127.0.0.1:8000/` or `/index.php` for the main hackability probe
- `/inspector/index.php` for the JavaScript object inspector
- `/inspector/display.php` for blind inspector results saved by `/inspector/save.php`

The Python app stores blind inspector results in `inspector/data/inspectorLogger.db` by default. Use `--database /path/to/inspectorLogger.db` to choose another SQLite file.

The Python server responds to `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `TRACE`, and `CONNECT` for the probe, inspector, redirect helper, and static asset routes; extension methods that use a normal path are routed the same way. `OPTIONS` returns the supported methods for known routes. For methods with request bodies, `application/x-www-form-urlencoded` parameters are accepted in addition to query string parameters; body parameters take precedence. `/inspector/save.php` accepts `objName` and `html` from `POST`, `PUT`, `PATCH`, `DELETE`, and other body-capable extension methods.

Supported probe query parameters match the original PHP version:

- `blind=1` renders JavaScript tests and saves their result for later inspection
- `exploits=0` disables exploit checks that are enabled by default
- `logExploits=0` disables logging exploit response contents while keeping exploit checks enabled

For example:

```text
http://127.0.0.1:8000/index.php?blind=1&exploits=0
```
