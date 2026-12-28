# Configuration reference

`drill-mcp` is configured from three sources, merged in this order (each
later source overrides keys set by an earlier one):

1. **Config file** (`--config path/to/drill.yaml`), a YAML mapping.
2. **Environment variables** (`DRILL_*`).
3. **CLI flags.**

There is no partial precedence per key: for any given key, whichever of the
three sources set it last (file, then environment, then CLI) wins outright.
A stale exported `DRILL_PASSWORD`, for example, silently overrides a
`password:` set in the config file — `unset` it if the file is meant to be
authoritative.

`user`/`password` can only come from the config file or from
`DRILL_USER`/`DRILL_PASSWORD`. There is no `--user`/`--password` CLI flag,
and no tool accepts a credential as an argument — credentials never appear
in a process's argv, where they would be visible to anything that can list
processes.

An example file with every key present is at
[`drill.example.yaml`](../drill.example.yaml).

## Unknown keys

The config file is validated strictly (Pydantic `extra="forbid"`): a key in
the YAML file that is not one of the fields below raises a `ConfigError` and
the server refuses to start. This also catches typos (e.g. `uurl:` instead
of `url:`) that would otherwise silently be ignored. Validation happens at
startup, not at first tool call — a server that starts is a server that is
configured correctly.

Numeric fields (`max_rows`, `max_result_bytes`, `timeout_seconds`) may be given as YAML strings
or environment-variable strings; they are coerced to `int` before
validation, and a value that cannot be parsed as an integer is a
`ConfigError`.

## Keys

| Key | Type | Default | Env var | CLI flag |
|---|---|---|---|---|
| `url` | string | `http://localhost:8047` | `DRILL_URL` | `--url` |
| `backend` | `rest` \| `jdbc` | `rest` | `DRILL_BACKEND` | `--backend` |
| `auth` | `none` \| `basic` \| `kerberos` | `none` | `DRILL_AUTH` | `--auth` |
| `user` | string or null | `null` | `DRILL_USER` | *(none)* |
| `password` | string or null | `null` | `DRILL_PASSWORD` | *(none)* |
| `max_rows` | integer > 0 | `1000` | `DRILL_MAX_ROWS` | `--max-rows` |
| `max_result_bytes` | integer > 0 | `200000` | `DRILL_MAX_RESULT_BYTES` | *(none)* |
| `timeout_seconds` | integer > 0 | `300` | `DRILL_TIMEOUT_SECONDS` | *(none)* |
| `writable_plugins` | list of strings | `[]` | *(none)* | `--writable-plugin` (repeatable) |
| `hidden_schemas` | list of strings | `[]` | *(none)* | `--hidden-schema` (repeatable) |
| `jdbc_driver_path` | string or null | `null` | `DRILL_JDBC_DRIVER_PATH` | *(none)* |
| `verbose_errors` | boolean | `true` | `DRILL_VERBOSE_ERRORS` | `--verbose-errors` / `--no-verbose-errors` |

`writable_plugins` and `hidden_schemas` have no environment-variable form —
only the config file or the repeatable `--writable-plugin` / `--hidden-schema`
CLI flags can set them. Each `--writable-plugin PLUGIN` or
`--hidden-schema SCHEMA` flag appends one entry; a CLI-supplied list replaces
the file's list entirely (there is no merging of file and CLI entries for
these two keys).

### `max_result_bytes`

Limits the size of the rows `run_query` returns, measured as compact JSON, so
that a few very wide rows cannot fill the model's context. Whichever of this
and `max_rows` is reached first applies. The default of 200,000 bytes is
roughly 50,000 tokens.

### `verbose_errors`

Controls how much of a Drill error the model sees.

- **On (default):** the model gets Drill's full text. This helps it correct its
  own SQL, but the text can contain data values, table names, and hostnames.
- **Off:** the model gets only the error type and query id, such as
  `VALIDATION ERROR`. The full text goes to the server's log on stderr.
  `get_profile` and `list_profiles` hide error text as well. Consider this for
  production servers with sensitive data.

Messages written by `drill-mcp` itself, such as policy refusals and timeouts,
are always shown in full.

Drill also exposes query profiles as a table, `sys.profiles_json`. When
`verbose_errors` is off, add `sys` to `hidden_schemas` so that error text
cannot be read from there.

### `timeout_seconds`

How long the REST backend waits for Drill to respond. When a query exceeds it,
`drill-mcp` cancels the query in Drill, so that it does not keep running
unattended, and says so in the error. Connecting is limited to 10 seconds, so
an unreachable Drill is reported quickly.

To find the query it has to cancel, `drill-mcp` starts each one with a comment
such as `/* drill-mcp 3f2a... */`. You will see it in Drill's query profiles.

There is no CLI flag; use the config file or `DRILL_TIMEOUT_SECONDS`. The JDBC
backend does not use this setting. Your MCP client may have a shorter timeout
of its own.

## Cross-field validation

Beyond per-field types, `Config` enforces two consistency rules after all
sources are merged:

- `auth: basic` requires both `user` and `password` to be set; otherwise
  `ConfigError`.
- `backend: jdbc` requires `jdbc_driver_path` to be set; otherwise
  `ConfigError`.

## `writable_plugins` and `hidden_schemas` matching

Both are lists of dotted plugin/schema prefixes (e.g. `dfs.tmp`, `sys`).
Matching is case-insensitive and component-wise: an entry `dfs` matches
`dfs.tmp` and `dfs.tmp.nested`, but not `dfsx.tmp` (matching is on whole
dotted components, not a raw string prefix). See
[`docs/tools.md`](tools.md) for how each list is enforced and its
surprising edge cases (in particular, `hidden_schemas` filtering the rows of
every `SHOW` command, not only `SHOW SCHEMAS`).
