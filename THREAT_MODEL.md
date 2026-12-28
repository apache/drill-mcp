# drill-mcp threat model

Apache Drill's [`THREAT_MODEL.md`](https://github.com/apache/drill/blob/master/THREAT_MODEL.md)
covers `apache/drill` and does not cover this repository. This document is
the threat model for `drill-mcp`. It says who the adversary is, what the
guard promises, and what it does not promise, so that reports can be
assessed against something concrete.

## Who the adversary is

**The MCP client is the adversary.** The server is launched by a trusted
operator who writes the config, chooses the Drill credentials, and sets the
policy. It then accepts tool calls from an MCP client driven by a large
language model, and that model's input is not under the operator's control:
a prompt-injected model, a hostile tool description, or untrusted content
pulled into the model's context can all produce arbitrary SQL. The guard in
[`drill_mcp/guard.py`](drill_mcp/guard.py) is what stands between that SQL
and the operator's data.

The operator is **not** an adversary. Anything the operator can do by
editing their own config file is a configuration choice, not a finding.

## What the guard promises

These are boundaries. A query that crosses one is a bug, and we want the
report.

- **Writes are denied by default.** `CREATE TABLE AS`, `CREATE VIEW`,
  `DROP TABLE`, and `DROP VIEW` reach only plugins named in
  `writable_plugins`. `INSERT`, `UPDATE`, `DELETE`, `MERGE`, `ALTER`,
  `USE`, and `REFRESH` are always refused.
- **Administration is absent, not disabled.** There is no code path for
  `ALTER SYSTEM` or for storage-plugin create, update, or delete.
- **`hidden_schemas` is a boundary, not a convenience filter.** If a schema
  is hidden, *every spelling* that reaches it must be refused. A query
  reaching a hidden schema through a form the guard fails to recognise is a
  bug in the guard, whatever the spelling: a table function, an EXPLAIN, a
  CTE, a subquery, a quoting trick, or a Drill syntax we have not seen yet.
- **System tables are an allowlist.** A query reads only `sys.version`,
  `sys.drillbits`, `sys.memory`, `sys.options`, and `sys.functions`, and
  reads `INFORMATION_SCHEMA` only when no schema is hidden.
- **One statement per call**, decided by a real parser rather than a regex.
- **Anything that fails to parse is refused**, tokenizer failures included.
  The guard fails closed: when it cannot resolve what a statement reaches,
  it refuses the statement.
- **Secrets are redacted** from `list_storage_plugins`, not configurably.
- **`max_rows` caps results** and a caller may only lower the cap.

## What the guard does not promise

These are not boundaries. A report resting on one of them will be closed
as working-as-intended, though we are glad to be shown we have drawn a
line in the wrong place.

- **It is not a filesystem sandbox, and it grants no access the Drill user
  does not already have.** Every query runs as the Drill identity in the
  operator's config, against a Drillbit the operator chose. The ceiling on
  what any query can read is whatever that Drillbit's OS user can read and
  whatever its storage plugins expose. A guard bypass therefore reaches
  only data that was already reachable by any client holding those
  credentials, and that any `drill` shell or REST call could already have
  read. It is a failure of the guard's own documented line, not privilege
  escalation on the host. Hardening the host is the operator's job: run the
  Drillbit as an unprivileged user and scope the `dfs` workspace
  `location` to the data you mean to expose, rather than leaving a root
  workspace pointed at `/`.
- **It does not authenticate or distinguish callers.** The transport is
  stdio and one process serves one client, so whoever can talk to the
  process has the configured user's Drill access and the process's policy.
  See "Deployment" in the [README](README.md#deployment).
- **It is not a defence against the operator.** Widening
  `writable_plugins`, emptying `hidden_schemas`, or pointing the server at
  a privileged Drill account are the operator's decisions.
- **It does not protect data the model has already seen.** Rows returned
  by a permitted query are in the model's context and outside our control.
- **It does not make Drill itself safe.** Bugs in Drill, in a storage
  plugin, or in a format reader belong to `apache/drill` and its threat
  model.

## Reporting

Report suspected vulnerabilities privately to
[security@apache.org](mailto:security@apache.org), per the ASF
[security policy](https://www.apache.org/security/). Do not open a public
issue or pull request for one.

**A report must include a query that actually executes.** We will not
assess a report whose reproducer was only shown to pass the guard. The
guard accepting a string proves nothing on its own: Drill rejects plenty
of SQL that sqlglot parses, and a string the guard allows but Drill refuses
reaches no data and is not a vulnerability. Specifically, please include:

- the exact SQL,
- the `hidden_schemas` and `writable_plugins` the guard was configured
  with,
- the output of the query run against a Drillbit on the **most recent
  released Drill version**, showing the rows it returned or the write it
  performed,
- that Drill version, and the `drill-mcp` commit tested.

Reports verified only at the guard level, generated without being run, or
tested against an unreleased or long-superseded Drill will be returned
with a request for the above rather than assessed.
