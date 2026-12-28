# Argveta — recursively discover subdomains using the VirusTotal API

Argveta asks VirusTotal for the known subdomains of a domain, then asks again for every subdomain it finds, walking the whole tree (`example.com` → `dev.example.com` → `api.dev.example.com` …). Many passive tools only query the root, so this often finds deeper names they miss.

It is fully passive: the only host it contacts is `virustotal.com`.

## ⚙️ Requirements

- Python `3.8+`
- `requests`
- A VirusTotal API key

## 🚀 Installation

```bash
git clone https://github.com/Aietix/Argveta.git
cd Argveta
pipx install .          # installs the `argveta` command
# or: pip install -r requirements.txt && python3 argveta.py ...
```

## 🔑 Setup

1. Get an API key from [VirusTotal](https://www.virustotal.com/).
2. Export it:

    ```bash
    export VT_API_KEY='your_api_key'
    ```

## 🛠️ Usage

```bash
argveta example.com
```

Subdomains are printed to **stdout** as they are found. Logs go to **stderr**, so piping works:

```bash
argveta example.com -silent | dnsx -silent | httpx -silent
cat roots.txt | argveta -silent -x out_of_scope.txt > subs.txt
```

### CLI options

| Option | Description | Default |
|---|---|---|
| `domains` | One or more root domains. Also read from `-l` or stdin | — |
| `-l, --list FILE` | File with root domains, one per line (`-` for stdin) | — |
| `-x, --exclude FILE` | Out-of-scope hosts (see below) | — |
| `-o, --output FILE` | Output file | `<domain>.<format>` (`subdomains.<format>` for several roots) |
| `-f, --format` | `csv`, `json` or `txt` | `csv` |
| `-s, --sleep SECONDS` | Minimum delay between API requests | `15` |
| `-d, --max-depth N` | Recurse at most N levels below each root (`0` = only query the roots) | unlimited |
| `-m, --max-requests N` | Stop after N API requests, retries included | unlimited |
| `--state FILE` | Save progress to FILE and resume from it if it exists | — |
| `--retries N` | Retries per request on rate limits / network / 5xx errors | `5` |
| `-silent` | Print only subdomains (errors still shown) | off |
| `-v, --verbose` | Debug logging | off |

### Staying in scope

Bug bounty programs often list out-of-scope assets. Put them in a file and pass it with `-x`:

```text
# out_of_scope.txt
blog.example.com          # excludes exactly this host
*.corp.example.com        # excludes everything below corp.example.com
```

Excluded hosts are not printed, not saved, and not queried further.

### Long runs and the daily quota

The free tier allows **4 requests/minute and 500/day**, and recursion uses one request per subdomain found (plus one per page of 40 results). Big targets can take more than a day's quota. Use `--state` so you never lose progress:

```bash
argveta example.com --state example.state.json
# Ctrl+C, quota exhausted, network down... run the same command again to continue.
```

The state file also acts as a cache: names already queried are never queried again. Use `-m` to cap how much of your quota one run can use, and `-d` to limit how deep it goes; resuming with a higher `-d` continues from where the limit stopped it. `-x` rules added later apply to a resumed run too.

A state file belongs to its root domains. You can add roots when resuming, but leaving some out is an error.

On a `429`, Argveta backs off and retries. If VirusTotal reports the quota is used up (`QuotaExceededError`), it saves everything and stops.

## 🧪 Example

```
$ argveta example.com -f txt
[INFO] Starting subdomain discovery for: example.com
[INFO] Output file: example.com.txt
sub1.example.com
sub2.example.com
sub3.sub2.example.com
...
[INFO] 42 subdomains saved to example.com.txt
[INFO] 57 API requests this run
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Finished |
| `1` | Bad API key, some queries failed, or a file could not be saved |
| `2` | Invalid arguments or input files |
| `3` | Stopped early: quota used up, `--max-requests` reached, or output pipe closed |
| `130` | Interrupted with Ctrl+C |

If a run stops or fails before finding anything, an existing output file is left untouched.

## 🧰 Development

```bash
python3 -m unittest -v
```

## ⚠️ Notes

- Only use this on targets you are authorized to test (for example, in-scope assets of a bug bounty program).
- VirusTotal asks users not to rotate multiple API keys to get around rate limits. Argveta deliberately uses one key.
