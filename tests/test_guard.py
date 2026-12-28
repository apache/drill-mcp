#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied.  See the License for the specific
# language governing permissions and limitations under the
# License.
#

import types

import pytest
import sqlglot
from sqlglot import exp

import drill_mcp.guard as guard_module
from drill_mcp.guard import Policy, PolicyError, check, is_show_command, matches_prefix


class TestSqlglotAssumptions:
    """Characterization tests: what the guard relies on sqlglot doing."""

    def test_parse_returns_one_statement_per_semicolon(self):
        assert len(sqlglot.parse("SELECT 1; SELECT 2", read="drill")) == 2

    def test_select_parses_to_select(self):
        stmt = sqlglot.parse_one("SELECT * FROM dfs.tmp.foo", read="drill")
        assert isinstance(stmt, exp.Select)

    def test_table_exposes_catalog_db_name(self):
        table = sqlglot.parse_one("SELECT * FROM dfs.tmp.foo", read="drill").find(
            exp.Table
        )
        assert table.catalog == "dfs"
        assert table.db == "tmp"
        assert table.name == "foo"

    def test_two_part_name_populates_db_not_catalog(self):
        table = sqlglot.parse_one("SELECT * FROM sys.options", read="drill").find(
            exp.Table
        )
        assert table.catalog == ""
        assert table.db == "sys"
        assert table.name == "options"

    def test_comments_are_stripped_by_the_tokenizer(self):
        stmt = sqlglot.parse_one("-- CREATE TABLE evil\nSELECT 1", read="drill")
        assert isinstance(stmt, exp.Select)

    def test_ctas_target_is_reachable_from_this(self):
        stmt = sqlglot.parse_one(
            "CREATE TABLE dfs.tmp.out AS SELECT * FROM dfs.raw.src", read="drill"
        )
        assert isinstance(stmt, exp.Create)
        target = stmt.this.this if isinstance(stmt.this, exp.Schema) else stmt.this
        assert isinstance(target, exp.Table)
        assert target.catalog == "dfs"
        assert target.db == "tmp"


OPEN = Policy(writable_plugins=("dfs.tmp",))
CLOSED = Policy()


class TestReadsAreAllowed:
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT 1",
            "SELECT * FROM dfs.tmp.foo",
            "SELECT a, b FROM dfs.tmp.foo WHERE a > 1 ORDER BY b",
            "WITH x AS (SELECT * FROM dfs.tmp.foo) SELECT * FROM x",
            "SELECT * FROM dfs.tmp.a UNION SELECT * FROM dfs.tmp.b",
            "SELECT * FROM dfs.tmp.a JOIN dfs.tmp.b ON a.id = b.id",
            "SHOW SCHEMAS",
            "SHOW TABLES",
            "DESCRIBE dfs.tmp.foo",
        ],
    )
    def test_permitted(self, sql):
        check(sql, CLOSED)  # does not raise


class TestWritesAreDeniedByDefault:
    @pytest.mark.parametrize(
        "sql",
        [
            "CREATE TABLE dfs.tmp.out AS SELECT * FROM dfs.tmp.src",
            "CREATE VIEW dfs.tmp.v AS SELECT 1",
            "DROP TABLE dfs.tmp.foo",
            "DROP VIEW dfs.tmp.v",
            "INSERT INTO dfs.tmp.foo VALUES (1)",
            "ALTER SYSTEM SET `planner.width.max_per_node` = 4",
            "ALTER SESSION SET `store.format` = 'json'",
            "USE dfs.tmp",
            "REFRESH TABLE METADATA dfs.tmp.foo",
            "UPDATE dfs.tmp.foo SET a = 1",
            "DELETE FROM dfs.tmp.foo",
            "MERGE INTO dfs.tmp.foo USING dfs.tmp.src ON true WHEN MATCHED THEN DELETE",
        ],
    )
    def test_rejected_with_no_writable_plugins(self, sql):
        with pytest.raises(PolicyError):
            check(sql, CLOSED)


class TestWritesWithAnAllowlist:
    def test_ctas_into_allowed_plugin_permitted(self):
        check("CREATE TABLE dfs.tmp.out AS SELECT * FROM dfs.raw.src", OPEN)

    def test_create_view_into_allowed_plugin_permitted(self):
        check("CREATE VIEW dfs.tmp.v AS SELECT 1", OPEN)

    def test_drop_in_allowed_plugin_permitted(self):
        check("DROP TABLE dfs.tmp.old", OPEN)

    def test_multi_table_drop_checks_every_target(self):
        with pytest.raises(PolicyError):
            check("DROP TABLE dfs.tmp.old, s3.bucket.prod", OPEN)

    def test_ctas_into_other_plugin_rejected(self):
        with pytest.raises(PolicyError, match="writable_plugins"):
            check("CREATE TABLE s3.bucket.out AS SELECT 1", OPEN)

    def test_sibling_workspace_rejected(self):
        with pytest.raises(PolicyError):
            check("CREATE TABLE dfs.raw.out AS SELECT 1", OPEN)

    def test_plugin_level_entry_permits_any_workspace(self):
        check("CREATE TABLE dfs.raw.out AS SELECT 1", Policy(writable_plugins=("dfs",)))

    def test_matching_is_case_insensitive(self):
        check("CREATE TABLE DFS.TMP.OUT AS SELECT 1", OPEN)

    def test_insert_still_rejected_even_when_plugin_writable(self):
        with pytest.raises(PolicyError):
            check("INSERT INTO dfs.tmp.foo VALUES (1)", OPEN)

    def test_unqualified_target_rejected(self):
        with pytest.raises(PolicyError):
            check("CREATE TABLE bare AS SELECT 1", OPEN)


class TestInjectionAttempts:
    def test_write_hidden_in_a_comment_is_not_a_write(self):
        check("-- CREATE TABLE dfs.tmp.x AS SELECT 1\nSELECT 1", CLOSED)

    def test_write_inside_a_string_literal_is_not_a_write(self):
        check("SELECT 'DROP TABLE dfs.tmp.foo' AS note", CLOSED)

    def test_stacked_statements_rejected(self):
        with pytest.raises(PolicyError, match="one statement"):
            check("SELECT 1; DROP TABLE dfs.tmp.foo", CLOSED)

    def test_stacked_statements_rejected_even_when_both_are_reads(self):
        with pytest.raises(PolicyError, match="one statement"):
            check("SELECT 1; SELECT 2", CLOSED)

    def test_trailing_semicolon_is_fine(self):
        check("SELECT 1;", CLOSED)

    def test_empty_sql_rejected(self):
        with pytest.raises(PolicyError):
            check("   ", CLOSED)

    def test_unparseable_sql_rejected(self):
        with pytest.raises(PolicyError, match="parse"):
            check("SELECT FROM WHERE ((", CLOSED)

    def test_tokenizer_failure_is_a_policy_error_not_a_crash(self):
        # An unterminated string literal raises sqlglot's TokenError, a sibling
        # of ParseError under SqlglotError, not a subclass of it. A guard that
        # only catches ParseError lets this escape uncaught.
        with pytest.raises(PolicyError, match="parse"):
            check("SELECT * FROM t WHERE note = 'it''s", CLOSED)

    def test_recursion_error_during_parsing_is_a_policy_error_not_a_crash(self):
        # Deeply nested parentheses can blow the recursive-descent parser's
        # stack with a RecursionError, which is not a SqlglotError. A parse
        # failure of any kind must be rejected, never propagate raw.
        deeply_nested = "SELECT " + "(" * 400 + "1" + ")" * 400
        with pytest.raises(PolicyError, match="parse"):
            check(deeply_nested, CLOSED)


class TestMatchesPrefix:
    def test_exact_match(self):
        assert matches_prefix("dfs.tmp", ["dfs.tmp"])

    def test_parent_entry_matches_child(self):
        assert matches_prefix("dfs.tmp", ["dfs"])

    def test_child_entry_does_not_match_parent(self):
        assert not matches_prefix("dfs", ["dfs.tmp"])

    def test_sibling_does_not_match(self):
        assert not matches_prefix("dfs.raw", ["dfs.tmp"])

    def test_case_insensitive(self):
        assert matches_prefix("DFS.TMP", ["dfs.tmp"])

    def test_no_partial_component_match(self):
        assert not matches_prefix("dfsx.tmp", ["dfs"])

    def test_empty_entries_never_match(self):
        assert not matches_prefix("dfs.tmp", [])


class TestEmbeddedWritesInsideReadRoots:
    """A statement whose root node is a read type can still contain a write in
    its subtree. Checking only the root type is not enough — the safety
    property must not depend on Drill's parser being narrower than sqlglot's
    Postgres dialect. Neither of these is executable Drill SQL, but the guard
    must not rely on that.
    """

    def test_write_inside_a_cte_is_rejected(self):
        with pytest.raises(PolicyError):
            check(
                "WITH x AS (INSERT INTO dfs.tmp.foo VALUES (1) RETURNING *) SELECT * FROM x",
                CLOSED,
            )

    def test_select_into_is_rejected(self):
        with pytest.raises(PolicyError):
            check("SELECT * INTO dfs.tmp.newt FROM dfs.raw.src", CLOSED)


class TestExplainRecursesIntoItsBody:
    """EXPLAIN is not blanket-safe: sqlglot parses it as an opaque exp.Command,
    so the guard must strip the leading EXPLAIN / EXPLAIN PLAN FOR keywords and
    re-run the full check on what remains, rather than trusting the keyword
    alone.
    """

    def test_explain_of_a_read_is_permitted(self):
        check("EXPLAIN PLAN FOR SELECT * FROM dfs.tmp.t", CLOSED)

    def test_explain_of_a_write_into_disallowed_plugin_is_rejected(self):
        with pytest.raises(PolicyError):
            check("EXPLAIN PLAN FOR CREATE TABLE s3.out AS SELECT 1", CLOSED)

    def test_explain_of_a_write_into_allowed_plugin_is_permitted(self):
        check("EXPLAIN PLAN FOR CREATE TABLE dfs.tmp.out AS SELECT 1", OPEN)

    def test_explain_of_a_hidden_schema_is_rejected(self):
        hidden = Policy(hidden_schemas=("sys",))
        with pytest.raises(PolicyError):
            check("EXPLAIN PLAN FOR SELECT * FROM sys.options", hidden)

    def test_deeply_nested_explain_is_rejected_not_a_stack_overflow(self):
        with pytest.raises(PolicyError):
            check("EXPLAIN " * 10 + "SELECT 1", CLOSED)


HIDDEN = Policy(hidden_schemas=("sys", "INFORMATION_SCHEMA"))


class TestHiddenSchemas:
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT * FROM sys.options",
            "SELECT * FROM sys.drillbits",
            "SELECT * FROM SYS.OPTIONS",
            "SELECT * FROM INFORMATION_SCHEMA.SCHEMATA",
            "SELECT * FROM information_schema.columns",
            "SELECT * FROM dfs.tmp.a JOIN sys.options ON a.k = sys.options.name",
            "SELECT * FROM (SELECT name FROM sys.options) t",
            "WITH o AS (SELECT * FROM sys.options) SELECT * FROM o",
            "SELECT * FROM dfs.tmp.a UNION SELECT name, val FROM sys.options",
            "SELECT (SELECT count(*) FROM sys.drillbits) AS n FROM dfs.tmp.a",
        ],
    )
    def test_hidden_schema_references_rejected(self, sql):
        with pytest.raises(PolicyError, match="hidden"):
            check(sql, HIDDEN)

    def test_show_tables_in_hidden_schema_rejected(self):
        with pytest.raises(PolicyError, match="hidden"):
            check("SHOW TABLES IN sys", HIDDEN)

    def test_hidden_schema_is_a_no_op_when_unconfigured(self):
        check("SELECT * FROM sys.options", CLOSED)

    def test_non_hidden_schemas_still_permitted(self):
        check("SELECT * FROM dfs.tmp.foo", HIDDEN)

    def test_similarly_named_schema_not_blocked(self):
        check("SELECT * FROM system_metrics.foo", HIDDEN)

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT * FROM table(dfs.`/etc/passwd`(type => 'text'))",
            "SELECT * FROM table(`dfs`.`/etc/passwd`(type => 'text'))",
            "SELECT * FROM table(dfs.`passwd`(type => 'text'))",
            "SELECT a FROM table(dfs.tmp.`x.csv`(type => 'text')) t",
            "SELECT * FROM (SELECT * FROM table(dfs.`/etc/passwd`(type => 'text')))",
            "WITH c AS (SELECT * FROM table(dfs.`/x`(type => 'text'))) SELECT * FROM c",
            "SELECT * FROM table(dfs.`x`(schema => 'inline=(c1 date)'))",
        ],
    )
    def test_hidden_schema_via_table_function_rejected(self, sql):
        # Drill reaches a file through table(plugin.`path`(opts)) as well as
        # through plugin.`path`. sqlglot parses the argument as a Dot chain
        # under an Anonymous call, so the exp.Table has no catalog or db and an
        # earlier guard let these through: verified against Drill 1.21.x, which
        # returns the file's rows.
        policy = Policy(hidden_schemas=("dfs", "sys"))
        with pytest.raises(PolicyError, match="hidden"):
            check(sql, policy)

    def test_table_function_on_a_visible_schema_still_permitted(self):
        policy = Policy(hidden_schemas=("dfs", "sys"))
        check("SELECT * FROM table(cp.`x.csv`(type => 'text'))", policy)

    def test_table_function_naming_no_schema_fails_closed(self):
        policy = Policy(hidden_schemas=("dfs",))
        with pytest.raises(PolicyError, match="does not name a schema"):
            check("SELECT * FROM table(foo(1))", policy)

    def test_table_function_unchecked_when_no_hidden_schemas(self):
        check("SELECT * FROM table(dfs.`/etc/passwd`(type => 'text'))", CLOSED)

    def test_hidden_check_applies_to_ctas_sources(self):
        policy = Policy(writable_plugins=("dfs.tmp",), hidden_schemas=("sys",))
        with pytest.raises(PolicyError, match="hidden"):
            check("CREATE TABLE dfs.tmp.out AS SELECT * FROM sys.options", policy)

    def test_hidden_schema_named_in_a_string_literal_is_fine(self):
        check("SELECT 'sys.options' AS note FROM dfs.tmp.a", HIDDEN)


class TestDrillDialectRegressions:
    """Regression coverage for the Postgres -> Drill dialect switch.

    Under the Postgres dialect these idiomatic Drill query forms failed to
    parse and were wrongly rejected: backtick identifier quoting (Drill's
    standard quoting) and querying a file directly by path, the single most
    common Drill query shape. The Drill dialect parses both.
    """

    def test_file_path_query_with_backtick_quoting_is_permitted(self):
        check("SELECT * FROM dfs.`/path/to/file.csv`", CLOSED)

    def test_information_schema_with_backtick_quoting_is_permitted(self):
        check("SELECT * FROM INFORMATION_SCHEMA.`TABLES`", CLOSED)

    def test_backtick_quoted_write_target_rejected_by_default(self):
        with pytest.raises(PolicyError):
            check("CREATE TABLE dfs.tmp.`out` AS SELECT 1", CLOSED)

    def test_backtick_quoted_write_target_permitted_with_allowlist(self):
        check("CREATE TABLE dfs.tmp.`out` AS SELECT 1", OPEN)

    def test_backtick_quoted_hidden_schema_still_caught(self):
        hidden = Policy(hidden_schemas=("sys",))
        with pytest.raises(PolicyError, match="hidden"):
            check("SELECT * FROM `sys`.options", hidden)


class TestIsShowCommand:
    """`is_show_command` deliberately does not try to distinguish `SHOW
    SCHEMAS`/`SHOW DATABASES` from other SHOW spellings: three attempts at
    that classification (a raw regex, exact literal equality, a
    comment-stripping regex) each leaked hidden schemas through some spelling
    the classifier failed to recognise (a LIKE clause, an embedded comment,
    an unbalanced `*/`). This is a single already-parsed-field check —
    `statement.this == "SHOW"` — with no text parsing left to get wrong, so
    it cannot fail open the way a classifier can.
    """

    def test_show_schemas_matches(self):
        assert is_show_command("SHOW SCHEMAS") is True

    def test_show_databases_matches(self):
        assert is_show_command("SHOW DATABASES") is True

    def test_show_tables_matches(self):
        """SHOW TABLES is also a SHOW command; the caller filters its rows
        too, as the fail-closed trade-off (see server.run_query)."""
        assert is_show_command("SHOW TABLES") is True

    def test_show_files_matches(self):
        assert is_show_command("SHOW FILES IN dfs.tmp") is True

    def test_lowercase_matches(self):
        assert is_show_command("show schemas") is True

    def test_mixed_case_matches(self):
        assert is_show_command("ShOw DaTaBaSeS") is True

    def test_leading_block_comment_still_matches(self):
        assert is_show_command("/* x */ SHOW SCHEMAS") is True

    def test_leading_line_comment_still_matches(self):
        assert is_show_command("-- comment\nSHOW DATABASES") is True

    def test_like_clause_still_matches(self):
        assert is_show_command("SHOW SCHEMAS LIKE '%dfs%'") is True

    def test_trailing_block_comment_still_matches(self):
        assert is_show_command("SHOW SCHEMAS /* trailing */") is True

    def test_no_space_before_comment_still_matches(self):
        assert is_show_command("SHOW/**/SCHEMAS") is True

    def test_trailing_semicolon_still_matches(self):
        assert is_show_command("SHOW SCHEMAS;") is True

    def test_trailing_line_comment_still_matches(self):
        assert is_show_command("SHOW SCHEMAS -- trailing comment") is True

    def test_nested_block_comment_still_matches(self):
        """This is the specific input that defeated the comment-stripping
        regex (`re.sub(r"/\\*.*?\\*/", " ", ...)`): non-greedy matching stops
        at the first `*/`, leaving `*/ SCHEMAS` behind. `is_show_command`
        never inspects that text at all, so it is unaffected."""
        assert is_show_command("SHOW /* /* nested */ */ SCHEMAS") is True

    def test_unbalanced_comment_delimiter_still_matches(self):
        """The other input that defeated the comment-stripping regex: a
        stray `*/` with no opener strips nothing, so the first token became
        `*/` instead of `SCHEMAS`."""
        assert is_show_command("SHOW */ SCHEMAS") is True

    def test_ordinary_select_does_not_match(self):
        assert is_show_command("SELECT * FROM dfs.tmp.notes") is False

    def test_select_mentioning_show_as_a_string_does_not_match(self):
        assert is_show_command("SELECT 'SHOW SCHEMAS' AS x") is False

    def test_unparseable_sql_returns_false_rather_than_raising(self):
        assert is_show_command("((((((") is False

    def test_empty_sql_returns_false(self):
        assert is_show_command("") is False


class TestCoverageGaps:
    """Exercises branches not reached by the scenarios above, so guard.py stays
    at 100% line coverage without weakening any other test.
    """

    def test_policy_from_config(self):
        cfg = types.SimpleNamespace(
            writable_plugins=["dfs.tmp"], hidden_schemas=["sys"]
        )
        policy = Policy.from_config(cfg)
        assert policy.writable_plugins == ("dfs.tmp",)
        assert policy.hidden_schemas == ("sys",)

    def test_matches_prefix_empty_qualified_name(self):
        assert not matches_prefix("", ["dfs"])

    def test_explain_with_no_body_rejected(self):
        with pytest.raises(PolicyError, match="no statement body"):
            check("EXPLAIN", CLOSED)

    def test_create_of_unsupported_kind_rejected(self):
        with pytest.raises(PolicyError, match="not permitted"):
            check("CREATE SCHEMA foo", CLOSED)

    def test_drop_of_unsupported_kind_rejected(self):
        with pytest.raises(PolicyError, match="not permitted"):
            check("DROP SCHEMA foo", CLOSED)

    def test_ctas_with_explicit_column_list_permitted(self):
        # The parenthesized column list wraps the target table in an
        # exp.Schema node; _write_targets must unwrap it to find the table.
        check("CREATE TABLE dfs.tmp.out (a INT) AS SELECT 1", OPEN)

    def test_create_with_no_resolvable_target_rejected(self):
        # Not reachable through any SQL text sqlglot will actually parse into
        # a Create/Drop with kind TABLE/VIEW: sqlglot always populates `this`
        # in that case. Exercised directly against the private function to
        # cover the defensive branch.
        stmt = exp.Create(kind="TABLE")
        with pytest.raises(PolicyError, match="could not determine the target"):
            guard_module._check_write(stmt, OPEN, 0)


class TestGuardLexesLikeDrill:
    """The guard must see the same tokens Drill does.

    Drill does not nest block comments, and does not treat a backslash in a
    string literal as an escape. Where the two lexers disagree, the guard
    judges different SQL from the SQL Drill runs.
    """

    HIDDEN = Policy(hidden_schemas=("sys",))

    @pytest.mark.parametrize(
        "statement",
        [
            "CREATE TABLE dfs.tmp.x AS SELECT 1 AS a",
            "CREATE VIEW dfs.tmp.x AS SELECT 1 AS a",
            "DROP TABLE dfs.tmp.x",
            "DROP VIEW dfs.tmp.x",
            "SELECT name FROM sys.options",
            "ALTER SYSTEM SET `store.json.all_text_mode` = true",
            "ALTER SESSION SET `store.json.all_text_mode` = true",
            "USE sys",
            "REFRESH TABLE METADATA dfs.tmp.x",
            "EXPLAIN PLAN FOR DROP TABLE dfs.tmp.x",
        ],
    )
    def test_nested_comment_opener_does_not_hide_a_statement(self, statement):
        with pytest.raises(PolicyError, match="not permitted|hidden|could not parse"):
            check(f"/* /* */ {statement} /* */ -- */ SELECT 1", self.HIDDEN)

    def test_backslash_does_not_escape_a_closing_quote(self):
        with pytest.raises(PolicyError, match="hidden"):
            check(r"SELECT '\' AS a, name FROM sys.options -- '", self.HIDDEN)

    @pytest.mark.parametrize(
        "sql",
        [
            "/* report */ SELECT 'ok' AS a",
            "SELECT 'it''s' AS a",
            r"SELECT 'C:\' AS a",
            r"SELECT * FROM dfs.tmp.x WHERE regexp_matches(a, '\d+')",
        ],
    )
    def test_ordinary_comments_and_literals_still_permitted(self, sql):
        check(sql, self.HIDDEN)


class TestUnusualTokensAreRefused:
    @pytest.mark.parametrize(
        "sql",
        [
            "SHOW TABLES // x",
            "EXPLAIN PLAN FOR SELECT 1 // x",
            "SELECT {fn UCASE('a')} AS a",
            'SELECT "a" FROM dfs.tmp.x',
            "SELECT 1 # x",
            "SELECT 1 \\ x",
            "SELECT\u00a01",
            "SELECT\u20281",
            "SELECT 1 \x00",
            "SHOW \x0b SCHEMAS",
        ],
    )
    def test_refused_outside_a_literal(self, sql):
        with pytest.raises(PolicyError, match="is not permitted outside"):
            check(sql, CLOSED)

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT 'https://x/{id}#\"y\"\\\u00a0' AS a",
            "SELECT * FROM dfs.`C:\\data//{x}#1.csv`",
            "SELECT 8 / 2 AS a, t.x[0] FROM dfs.tmp.t t WHERE a <> 1 AND b != 2",
            "SELECT a\r\n\t FROM dfs.tmp.x",
            "SELECT prénom FROM dfs.tmp.x",
        ],
    )
    def test_permitted_in_literals_and_ordinary_sql(self, sql):
        check(sql, CLOSED)


class TestSystemTables:
    HIDDEN = Policy(hidden_schemas=("hr",))

    @pytest.mark.parametrize("policy", [CLOSED, HIDDEN])
    @pytest.mark.parametrize(
        "table", ["version", "drillbits", "memory", "options", "functions", "`OPTIONS`"]
    )
    def test_known_safe_tables_are_permitted(self, table, policy):
        check(f"SELECT * FROM sys.{table}", policy)

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT * FROM sys.boot",
            "SELECT * FROM SYS.`Boot`",
            "SELECT * FROM sys.profiles",
            "SELECT json FROM sys.profiles_json",
            "SELECT * FROM sys.connections",
            "SELECT * FROM sys.threads",
            "SELECT * FROM sys.added_in_a_future_release",
            "SELECT * FROM sys.version, sys.boot",
            "SELECT (SELECT max(string_val) FROM sys.boot) AS a FROM dfs.tmp.x",
            "WITH b AS (SELECT * FROM sys.boot) SELECT * FROM b",
            "EXPLAIN PLAN FOR SELECT * FROM sys.boot",
            "DESCRIBE sys.boot",
            "SELECT * FROM table(sys.boot(type => 'text'))",
        ],
    )
    def test_other_system_tables_are_refused(self, sql):
        with pytest.raises(PolicyError, match="system table"):
            check(sql, CLOSED)

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT * FROM INFORMATION_SCHEMA.SCHEMATA",
            "SELECT * FROM information_schema.`TABLES`",
            "SELECT 1 AS a FROM dfs.tmp.x UNION SELECT 1 FROM INFORMATION_SCHEMA.VIEWS",
        ],
    )
    def test_information_schema_is_refused_only_when_a_schema_is_hidden(self, sql):
        check(sql, CLOSED)
        with pytest.raises(PolicyError, match="list_schemas"):
            check(sql, self.HIDDEN)

    def test_similar_names_elsewhere_are_unaffected(self):
        check("SELECT * FROM dfs.tmp.boot", self.HIDDEN)
        check("SELECT * FROM dfs.sys.boot", self.HIDDEN)
        check("SELECT * FROM boot", self.HIDDEN)
