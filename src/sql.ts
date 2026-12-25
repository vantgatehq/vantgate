// Whether a call surely only reads a database: one SELECT in which every token is known to be harmless.
// It lifts a question, so it never looks for what is bad: what is not on a list here is asked about.
// The server's dialect is not known. A text that Postgres, MySQL, SQLite, BigQuery, Snowflake or SQL Server would cut into
// different tokens (a backslash before a quote, `#`, `--x`, /* */, [a name], $$, ''') is not one we can read, so it is asked about too.
// shortcut: a view, an operator, a cast or an overload that the user's own database defines can still run code of theirs; only the server could tell.

import { withoutTexts } from './fetched.ts';
import { programAt, shellCommands } from './named.ts';
import { COMMAND_ARG, withLines } from './outgoing.ts';

/** The argument with the statement. */
const CODE = /^(?:sql|query|statement|sql_?query|sql_?statement|query_?text)$/i;
/** Arguments that only say where or how much. */
const PLACE = /^(?:project|database|db|schema|warehouse|catalog|dataset|location|region|connection|cluster|branch|workspace|org|organization|instance)(?:_?(?:id|name|ref))?$/i;

/** What may be switched on beside the statement: `save_as_table: true` is not one of them. */
const HARMLESS = /^(?:read_?only|dry_?run|(?:use_?)?(?:legacy_?sql|query_?cache|cache)|pretty|verbose|explain|analyze|raw|stream|async|wait|(?:include|with|show)_?(?:headers?|metadata|schema|columns?|types?|stats?|row_?count))$/i;

const set = (words: string): Set<string> => new Set(words.split(/\s+/));

// Functions of the databases themselves that change nothing, reach nothing outside and run no text they are given.
const FUNCTIONS = set(`ABS ACOS AGE ANY_VALUE APPROX_COUNT_DISTINCT ARRAY_AGG ARRAY_APPEND ARRAY_CAT ARRAY_LENGTH ARRAY_LOWER ARRAY_POSITION
ARRAY_POSITIONS ARRAY_REMOVE ARRAY_SIZE ARRAY_TO_JSON ARRAY_TO_STRING ARRAY_UPPER ASCII ASIN ATAN ATAN2 AVG BIT_AND BIT_LENGTH BIT_OR BOOL_AND BOOL_OR BTRIM
CARDINALITY CAST CBRT CEIL CEILING CHAR CHARINDEX CHAR_LENGTH CHARACTER_LENGTH CHR COALESCE COL_DESCRIPTION CONCAT CONCAT_WS CONVERT CORR COS
COUNT COUNTIF COUNT_IF COVAR_POP COVAR_SAMP CUME_DIST CURDATE CURRENT_DATABASE CURRENT_DATE CURRENT_SCHEMA CURRENT_SCHEMAS CURRENT_SETTING
CURRENT_TIME CURRENT_TIMESTAMP CURTIME DATE DATEADD DATEDIFF DATENAME DATEPART DATETIME DATETIME_DIFF DATETIME_TRUNC DATE_ADD DATE_BIN DATE_DIFF DATE_FORMAT
DATE_PART DATE_SUB DATE_TRUNC DAY DAYNAME DAYOFMONTH DAYOFWEEK DAYOFYEAR DECODE DEGREES DENSE_RANK DIV ENCODE EVERY EXP EXTRACT FIELD FIND_IN_SET FIRST_VALUE FLOOR
FORMAT FORMAT_DATE FORMAT_TIMESTAMP FORMAT_TYPE FROM_UNIXTIME GENERATE_DATE_ARRAY GENERATE_SERIES GENERATE_SUBSCRIPTS GETDATE GREATEST
GROUPING GROUP_CONCAT HAS_COLUMN_PRIVILEGE HAS_DATABASE_PRIVILEGE HAS_FUNCTION_PRIVILEGE HAS_SCHEMA_PRIVILEGE HAS_TABLE_PRIVILEGE HEX HOUR IF
IFF IFNULL INITCAP INSTR ISFINITE ISNULL JSONB_AGG JSONB_ARRAY_ELEMENTS JSONB_ARRAY_ELEMENTS_TEXT JSONB_ARRAY_LENGTH JSONB_BUILD_ARRAY
JSONB_BUILD_OBJECT JSONB_EACH JSONB_EACH_TEXT JSONB_EXTRACT_PATH JSONB_EXTRACT_PATH_TEXT JSONB_OBJECT_AGG JSONB_OBJECT_KEYS JSONB_PRETTY JSONB_TYPEOF
JSON_AGG JSON_ARRAY JSON_ARRAYAGG JSON_ARRAY_ELEMENTS JSON_ARRAY_ELEMENTS_TEXT JSON_ARRAY_LENGTH JSON_BUILD_ARRAY JSON_BUILD_OBJECT JSON_EACH
JSON_EACH_TEXT JSON_EXTRACT JSON_EXTRACT_PATH JSON_EXTRACT_PATH_TEXT JSON_EXTRACT_SCALAR JSON_GROUP_ARRAY JSON_GROUP_OBJECT JSON_OBJECT JSON_OBJECTAGG
JSON_OBJECT_AGG JSON_OBJECT_KEYS JSON_QUERY JSON_TREE JSON_TYPE JSON_TYPEOF JSON_UNQUOTE JSON_VALID JSON_VALUE JULIANDAY JUSTIFY_DAYS JUSTIFY_HOURS
JUSTIFY_INTERVAL LAG LAST_DAY LAST_VALUE LCASE LEAD LEAST LEFT LEN LENGTH LISTAGG LN LOCATE LOG LOG10 LOG2 LOWER LPAD LTRIM MAKE_DATE MAKE_INTERVAL
MAKE_TIMESTAMP MAX MD5 MEDIAN MIN MINUTE MOD MODE MONTH MONTHNAME NOW NTH_VALUE NTILE NULLIF NUM_NONNULLS NUM_NULLS NVL NVL2 OBJ_DESCRIPTION
OCTET_LENGTH OVERLAY PARSE_DATE PARSE_JSON PARSE_TIMESTAMP PERCENTILE_CONT PERCENTILE_DISC PERCENT_RANK PG_COLUMN_SIZE PG_DATABASE_SIZE
PG_ENCODING_TO_CHAR PG_GET_CONSTRAINTDEF PG_GET_EXPR PG_GET_FUNCTIONDEF PG_GET_FUNCTION_ARGUMENTS PG_GET_FUNCTION_IDENTITY_ARGUMENTS PG_GET_FUNCTION_RESULT
PG_GET_INDEXDEF PG_GET_PARTKEYDEF PG_GET_RULEDEF PG_GET_SERIAL_SEQUENCE PG_GET_TRIGGERDEF PG_GET_USERBYID PG_GET_VIEWDEF PG_INDEXES_SIZE PG_IS_IN_RECOVERY
PG_POSTMASTER_START_TIME PG_RELATION_SIZE PG_SIZE_PRETTY PG_TABLE_IS_VISIBLE PG_TABLE_SIZE PG_TABLESPACE_SIZE PG_TOTAL_RELATION_SIZE PG_TYPEOF PI POSITION POW POWER
PRINTF QUARTER QUOTE_IDENT QUOTE_LITERAL RADIANS RANK REGEXP_COUNT REGEXP_CONTAINS REGEXP_EXTRACT REGEXP_INSTR REGEXP_LIKE REGEXP_MATCH REGEXP_MATCHES
REGEXP_REPLACE REGEXP_SPLIT_TO_ARRAY REGEXP_SPLIT_TO_TABLE REGEXP_SUBSTR REGR_INTERCEPT REGR_R2 REGR_SLOPE REPEAT REPLACE REVERSE RIGHT ROUND ROW_NUMBER ROW_TO_JSON
RPAD RTRIM SAFE_CAST SAFE_DIVIDE SECOND SHOBJ_DESCRIPTION SIGN SIN SPLIT SPLIT_PART SQRT STARTS_WITH STDDEV STDDEV_POP STDDEV_SAMP STRFTIME STRING_AGG
STRING_TO_ARRAY STRPOS STR_TO_DATE STUFF SUBSTR SUBSTRING SUBSTRING_INDEX SUM TAN TIME TIMEDIFF TIMESTAMP TIMESTAMPDIFF TIMESTAMP_DIFF TIMESTAMP_SECONDS TIMESTAMP_SUB
TIMESTAMP_TRUNC TIMEZONE TOTAL TO_CHAR TO_DATE TO_HEX TO_JSON TO_JSONB TO_NUMBER TO_REGCLASS TO_REGPROC TO_REGPROCEDURE TO_REGTYPE TO_TIMESTAMP TO_TSQUERY TO_TSVECTOR TRANSLATE TRIM TRUNC
TRY_CAST TRY_CONVERT TS_RANK TYPEOF UCASE UNIXEPOCH UNIX_TIMESTAMP UNNEST UPPER VARIANCE VAR_POP VAR_SAMP WEBSEARCH_TO_TSQUERY WEEK WEEKDAY
WIDTH_BUCKET YEAR PLAINTO_TSQUERY L2_DISTANCE COSINE_DISTANCE INNER_PRODUCT VECTOR_DIMS VECTOR_NORM L2_NORM VERSION PG_BACKEND_PID CLOCK_TIMESTAMP STATEMENT_TIMESTAMP PG_DESCRIBE_OBJECT PG_HAS_ROLE
BIGNUMERIC BIT CHARACTER DECIMAL DOUBLE FLOAT NUMERIC NVARCHAR TIMESTAMPTZ VARBIT VARCHAR VARYING VECTOR`);

/** Words that a parenthesis may follow without a call. */
const BEFORE_PAREN = set(`ALL AND ANY ARRAY AS BETWEEN BY CASE CUBE DISTINCT ELSE EXCEPT EXISTS FILTER FROM GROUP HAVING ILIKE IN INTERSECT INTERVAL IS JOIN LATERAL
LIKE LIMIT NOT OFFSET ON OR OVER ROLLUP ROW SELECT SETS SOME THEN TOP UNION USING VALUES WHEN WHERE`);

/** Those of them that are names of functions too, unless one of these stands before. */
const PLACED: Record<string, RegExp> = { FILTER: /^\)$/, OVER: /^(?:\)|NULLS)$/, SETS: /^GROUPING$/, TOP: /^(?:SELECT|DISTINCT|ALL)$/, ROLLUP: /^(?:BY|,)$/, CUBE: /^(?:BY|,)$/ };

const EXPLAINS = set('ANALYZE VERBOSE QUERY PLAN EXTENDED COSTS SETTINGS GENERIC_PLAN BUFFERS SERIALIZE WAL TIMING SUMMARY MEMORY FORMAT TEXT JSON YAML XML ON OFF TRUE FALSE');

/** Never in a statement we let through, wherever they stand. */
const ACTS = set('INSERT UPDATE DELETE MERGE UPSERT DROP ALTER CREATE TRUNCATE GRANT REVOKE DENY EXEC EXECUTE CALL INTO COPY OUTFILE DUMPFILE EXPORT UESCAPE PROCEDURE');
/** SQL Server needs no `;` between statements, so these would start a second one after an expression. Elsewhere they are names of columns. */
const STARTS = set(`ADD ATTACH BACKUP BEGIN BREAK BULK CHECKPOINT CLOSE COMMIT CONTINUE CONVERSATION DBCC DEALLOCATE DECLARE DETACH DISABLE DO ENABLE GET GO GOTO HANDLER IF KILL LINENO LOAD LOCK MOVE OPEN
PRAGMA PRINT RAISERROR READTEXT RECEIVE RECONFIGURE REINDEX RENAME RESTORE RETURN REVERT ROLLBACK SAVE SEND SET SETUSER SHUTDOWN THROW UPDATETEXT USE VACUUM WAITFOR WHILE WRITETEXT`);
/** What the name of a column may follow. All are reserved in SQL Server, so none of them is a name that ends a statement. */
const BEFORE_NAME = set(', . ( [ ALL AND AS BETWEEN BY CASE DISTINCT ELSE FROM HAVING IN JOIN LIKE NOT ON OR SELECT THEN WHEN WHERE');
/** Tables where Postgres and MySQL keep passwords. */
const SECRET = set('PG_AUTHID PG_SHADOW PG_USER_MAPPING PG_USER_MAPPINGS PG_LARGEOBJECT PG_HBA_FILE_RULES PG_FILE_SETTINGS PG_STAT_SSL PG_SUBSCRIPTION');
/** Postgres calls a function for `x.its_name` too, and a sequence moves on for `x.nextval`. */
const CALLED_BY_DOT = /^(?:PG_(?!CATALOG$)|LO_|DBLINK|NEXTVAL$|QUERY_TO_|SET_CONFIG$|SETVAL$|TS_STAT$)/;
const OPERATORS = set('= <> != == < > <= >= <=> + - * / % || :: ? & | ^ ~ ~* !~ !~* ~~ ~~* !~~ !~~* -> ->> @> <@ @@ && ?| ?& <-> => << >>');

// Anywhere, also in a string: control characters, spaces that only some databases take for one, and templates that a server may fill in first.
const UNSURE = /[\0-\x08\x0e-\x1f\x7f\x85]|[^\S \t\r\n]|\r(?!\n)|'''|"""|\{\{|\{%|[$#]\{|\$\(|\]\]/;
// A server may cut the text at every `;` by itself, so one in a string or a comment is not read either.
// Lines that a command line program keeps for itself, whatever stands around them: GO, :out, !!.
const CLIENT = /^[ \t]*(?:GO\b|:[a-z!]|!!)/im;
const TOKEN = new RegExp([
  String.raw`(?<skip>\s+|--(?=\s|$)[^\r\n;]*(?=[\r\n]|$))`,
  String.raw`(?<string>'(?:[^'\\;]|''|\\(?!'))*')`,
  '(?<quoted>"[^"\\\\/:;]*"|`[\\w.*$ -]+`)',
  String.raw`(?<number>(?:\d+(?:\.\d+)?|\.\d+)(?:e[+-]?\d+)?|\$\d+)`,
  String.raw`(?<word>[\p{L}_][\p{L}\p{N}_]*)`,
  String.raw`(?<op>(?:(?!--|\/\*)[-+*\/<>=~!@%^&|?:])+)`,
  String.raw`(?<mark>[(),.;[\]])`,
].join('|'), 'iuy');

interface Token {
  kind: string;
  /** Upper case for a word. */
  text: string;
}

const bare = (name: string): string => name.replace(/[^\p{L}\p{N}_]/gu, '').toUpperCase();

function tokens(sql: string): Token[] | undefined {
  const found: Token[] = [];
  let brackets = 0;
  for (let at = 0; at < sql.length; at = TOKEN.lastIndex) {
    TOKEN.lastIndex = at;
    const m = TOKEN.exec(sql);
    if (!m) return undefined;
    const kind = Object.keys(m.groups!).find((k) => m.groups![k] !== undefined)!;
    const last = found.at(-1);
    // [a "] is a whole name in SQL Server and SQLite, and what we take for a string or a comment would run there.
    if (brackets && /^(?:skip|string|quoted)$/.test(kind) && m[0].includes(']')) return undefined;
    if (m[0] === '[') brackets++;
    if (m[0] === ']') brackets--;
    if (kind === 'skip') continue;
    if (kind === 'string' || kind === 'quoted') {
      // E'…', N'…', X'…' are strings; Oracle's q'[…]' and Postgres' U&"…" are not cut the way we did.
      if (/[\p{L}\p{N}_&]/u.test(sql[at - 1] ?? '') && !(last?.kind === 'word' && /^(?:[BENRX]|DATE|TIMESTAMP|INTERVAL)$/.test(last.text))) return undefined;
    }
    // One name: f$1 in Postgres, 1f in MySQL, x@@ and @@BY in SQL Server.
    if (/[\p{L}\p{N}_]/u.test(sql[at - 1] ?? '') && (kind === 'word' || /^\$|@/.test(m[0]))) return undefined;
    if (kind !== 'op' && sql[at - 1] === '@') return undefined;
    found.push({ kind, text: kind === 'word' ? m[0].toUpperCase() : m[0] });
  }
  return found;
}

/** Statements that all only read, in every dialect named above. */
export function onlyReads(sql: string): boolean {
  if (sql.length > 100_000 || UNSURE.test(sql) || CLIENT.test(sql)) return false;
  const statements: Token[][] = [[]];
  for (const t of tokens(sql) ?? []) t.text === ';' ? statements.push([]) : statements.at(-1)!.push(t);
  const said = statements.filter((s) => s.length);
  return said.length > 0 && said.every(reads);
}

function reads(all: Token[]): boolean {
  let start = 0;
  if (all[0]?.text === 'EXPLAIN') {
    start = 1;
    if (all[1]?.text === '(') start = all.findIndex((t) => t.text === ')') + 1;
    else while (EXPLAINS.has(all[start]?.text ?? '')) start++;
    if (!all.slice(1, start).every((t) => EXPLAINS.has(t.text) || /^[(),]$/.test(t.text))) return false;
  }
  // `list`: in the WITH list of this parenthesis; `select`: its SELECT was seen.
  const open: { by: string; clause: string; select: boolean; list: boolean }[] = [{ by: '', clause: '', select: false, list: false }];
  let brackets = 0;
  // Postgres calls a function f for `x.f` when x is the single value of a function in FROM: SELECT x.f FROM generate_series(1, 9) x.
  const dotted: [owner: string, name: string][] = [];
  const values: { owner: string; columns: string[] }[] = [];
  for (let i = start; i < all.length; i++) {
    const { kind, text } = all[i]!;
    const before = i > start ? all[i - 1]! : undefined;
    const next = all[i + 1]?.text;
    const here = open.at(-1)!;
    const name = kind === 'word' || kind === 'quoted';
    // The first word of the statement and of every parenthesis of a WITH list.
    if (!here.select && !here.list && (open.length === 1 || here.by === 'WITH') && !/^(?:\(|SELECT|WITH|VALUES)$/.test(text)) return false;
    if (kind === 'op') {
      if (!OPERATORS.has(text) && !(/^.+[-+*]$/.test(text) && OPERATORS.has(text.slice(0, -1)))) return false;
      if (text === '->>' && !/^['\d]/.test(next ?? '')) return false; // Snowflake: the next statement
    } else if (kind === 'string') {
      // DuckDB and ClickHouse open a file or an address named so.
      if (here.select && here.clause === 'FROM' && /^(?:FROM|JOIN|,)$/.test(before?.text ?? '')) return false;
    } else if (text === '[') {
      // ARRAY[…] and one place or a slice of an array: a[1], a[1:3]. Any other bracket is a name in SQL Server and SQLite.
      if (before?.text !== 'ARRAY' && !(brackets && /^[[,]$/.test(before?.text ?? ''))) {
        i++;
        while (all[i]?.kind === 'number' || all[i]?.text === ':') i++;
        if (all[i]?.text !== ']') return false;
      } else brackets++;
    } else if (text === ']') brackets--;
    else if (text === ')') {
      const { by } = open.pop()!;
      const outer = open.at(-1);
      if (!outer) return false;
      if (outer.clause !== 'SELECT' && FUNCTIONS.has(by)) {
        let at = i + 1;
        while (/^(?:WITH|ORDINALITY|AS)$/.test(all[at]?.text ?? '')) at++;
        const columns = ['KEY', 'VALUE', 'ORDINALITY'];
        if (all[at + 1]?.text === '(') for (let j = at + 2; j < all.length && all[j]!.text !== ')'; j++) columns.push(bare(all[j]!.text));
        for (const owner of [by, bare(all[at]?.text ?? '')]) values.push({ owner, columns: [owner, ...columns] });
      }
    } else if (text === '(') {
      if (before?.text === ']' || before?.kind === 'number') return false; // SQL Server: [name](1)
      if (before?.text === 'FROM' && all[i - 2]?.text === 'ROWS') return false; // Postgres: ROWS FROM (f(1)) x, see `dotted`
      const by = before?.kind === 'word' ? before.text : '';
      // (SELECT …) UNION (SELECT …) and the body of a WITH: a statement of its own.
      const own = here.list ? /^(?:AS|MATERIALIZED)$/.test(by) : !here.select && (open.length === 1 || here.by === 'WITH');
      if (own && !here.list) here.select = true;
      open.push({ by: own ? 'WITH' : by, clause: '', select: false, list: false });
    }
    if (!name) continue;
    if (SECRET.has(bare(text))) return false;
    if (here.list) {
      // WITH a AS (…), b (x, y) AS NOT MATERIALIZED (…) SELECT: nothing else may stand in it.
      if (text === 'SELECT') here.list = false;
      else if (before?.text === ')') {
        if (text !== 'AS') return false;
      } else if (!/^(?:WITH|RECURSIVE|,)$/.test(before?.text ?? '') && !/^(?:AS|NOT|MATERIALIZED)$/.test(text)) return false;
    }
    if (kind === 'word') {
      if (ACTS.has(text)) return false;
      if (STARTS.has(text) && before && !BEFORE_NAME.has(before.text) && (before.kind !== 'op' || /[*@]$/.test(before.text))) return false;
      if (text === 'FETCH' && !(/^(?:FIRST|NEXT)$/.test(next ?? '') && (all[i + 2]?.kind === 'number' || /^ROWS?$/.test(all[i + 2]?.text ?? '')))) return false; // FETCH NEXT FROM a_cursor
      if (text === 'FOR' && (!/^(?:SUBSTRING|OVERLAY)$/.test(here.by) || before?.text === 'VALUE')) return false; // FOR UPDATE, NEXT VALUE FOR
      // A single value in FROM without a parenthesis, see `dotted`.
      if (here.clause === 'FROM' && /^(?:CURRENT_(?:CATALOG|DATE|ROLE|SCHEMA|TIME|TIMESTAMP|USER)|SESSION_USER|SYSTEM_USER|LOCALTIME|LOCALTIMESTAMP)$/.test(text) && /^(?:FROM|JOIN|LATERAL|,|\()$/.test(before?.text ?? '')) return false;
      if (text === 'WITH' && !here.select) here.list = true;
      if (text === 'SELECT' || (text === 'VALUES' && here.by === 'WITH')) here.select = true;
      if (/^(?:SELECT|FROM|WHERE|GROUP|ORDER|HAVING|LIMIT|ON|USING)$/.test(text)) here.clause = text;
      if (text === 'JOIN') here.clause = 'FROM';
    }
    const own = before?.text === '.' && /^(?:PG_CATALOG|SAFE)$/.test(all[i - 2]?.text ?? '') && all[i - 3]?.text !== '.';
    if (before?.text === '.' && !own) {
      const owner = all[i - 2];
      if ((owner?.kind !== 'word' && owner?.kind !== 'quoted') || CALLED_BY_DOT.test(bare(text)) || bare(owner.text) === 'MYSQL') return false;
      if (Buffer.byteLength(owner.text) > 63) return false; // Postgres cuts it there, so it may be the name of another
      dotted.push([bare(owner.text), bare(text)]);
    }
    if (next !== '(' || here.list) continue;
    // In FROM a name after AS or a closing parenthesis is an alias with its columns: AS t(a, b). Elsewhere it may be a call: 1 OPERATOR(+) f(x).
    if (here.clause === 'FROM' && before && /^(?:AS|\)|ORDINALITY)$/.test(before.text) && !BEFORE_PAREN.has(text)) continue;
    if (!FUNCTIONS.has(text) || (before?.text === '.' && !own)) if (before?.text === '.' || !BEFORE_PAREN.has(text) || (PLACED[text] && !PLACED[text].test(before?.text ?? '')) || (/^(?:CUBE|ROLLUP)$/.test(text) && here.clause !== 'GROUP')) return false;
  }
  return open.length === 1 && open[0]!.select && brackets === 0 && dotted.every(([owner, name]) => values.every((v) => v.owner !== owner || v.columns.includes(name)));
}

/** Whether the arguments hold one statement that only reads and nothing else that could say more. */
export function readsSql(args: unknown): boolean {
  if (typeof args !== 'object' || args === null || Array.isArray(args)) return false;
  let sql: string | undefined;
  for (const [key, value] of Object.entries(args)) {
    if (value === null || value === false || typeof value === 'number' || (value === true && HARMLESS.test(key))) continue;
    if (typeof value === 'string' && CODE.test(key) && sql === undefined) sql = value;
    else if (typeof value !== 'string' || !PLACE.test(key) || !/^[\w.:-]{0,200}$/.test(value)) return false;
  }
  return sql !== undefined && onlyReads(sql);
}

// The other direction: a query that changes something, sent to a tool whose name does not say that it takes SQL (`run-raw-sql`, `apply_migration`).
// Only ever a reason to ask. What the text goes into decides how sure it has to be:
// 'sql', an argument named so or described as SQL: everything that does not surely read. 'open', `query` or `statement` and nothing said about it:
// only text built like a statement, since `query` is mostly the words of a search. 'words', described as a search: nothing.
// shortcut: GraphQL, Cypher and MongoDB queries are not read, nor SQL in an argument of another name (`code`, `command`, `text`).

export type Takes = 'sql' | 'open' | 'words';

const NAMED_SQL = /^ddl$|^(?:(?:raw|custom|plain|the)_?)?sql(?:_?(?:query|queries|statements?|text|string|commands?|script|code))?$|_sql$|[a-z]Sql$/i;
const MAY_BE_SQL = /^(?:quer(?:y|ies)|statements?|q|query_?(?:text|string)|migrations?)$/i;
/** What the argument of any other name (`command`, `code`) is said to take. */
const TAKES_SQL = /\bsql\s+(?:quer(?:y|ies)|statements?|commands?|code|scripts?|text|to\s+(?:run|execute))\b/i;
/** The text of a statement that is given as an object: { query: { text, values } }. */
const TEXT_OF = /^(?:text|raw|body|string|value|content|code)$/i;
const SEARCHED = /\b(?:search(?:e[sd]|ing)?|keywords?|natural[- ]language|question)\b/i;
const SQL = /(?<!no)sql\b/i;
const DATA = /\b(?:databases?|tables?|postgres|snowflake|bigquery|redshift|warehouse)\b/i;
const NOT_SQL = /\b(?:not|no|without|instead of|like|-like|style)\b[^.]{0,20}sql\b|sql[- ](?:like|style)\b/i;
const says = (x: unknown): string => (typeof x === 'string' ? x.slice(0, 2000) : '');
const record = (x: unknown): Record<string, unknown> => (typeof x === 'object' && x !== null && !Array.isArray(x) ? (x as Record<string, unknown>) : {});

/** What the server says that the arguments of a tool take: only those that may be SQL are in it. */
export function sqlArguments(tool: Record<string, unknown>): Map<string, Takes> {
  const found = new Map<string, Takes>();
  for (const [key, schema] of Object.entries(record(record(tool.inputSchema).properties))) {
    const own = says(record(schema).description);
    if (!MAY_BE_SQL.test(key)) {
      if (TAKES_SQL.test(own) && !NOT_SQL.test(own) && !/path|file|name|id$/i.test(key)) found.set(key, 'open');
      continue;
    }
    // Without a word about the argument, the tool's own name and description speak for it.
    const about = SQL.test(own) || SEARCHED.test(own) ? own : `${own} ${says(tool.name).replace(/([a-z])(?=[A-Z])|[_-]/g, '$1 ')} ${says(tool.description)}`;
    const sql = SQL.test(about) && !NOT_SQL.test(about);
    found.set(key, SEARCHED.test(about) ? (sql || DATA.test(about) ? 'open' : 'words') : sql ? 'sql' : 'open');
  }
  return found;
}

// Every repeat has an end, so that a long text costs no more than its length.
const N = '[\\w."`[\\]$@#-]{1,200}';
const _ = '\\s{1,50}';
const IF = `(?:if${_}(?:not${_})?exists${_})?`;
const ENDS = '\\s{0,50}(?:$|[;,()\\\\]|--|\\/\\*|(?:end|else|go|if)\\b)';
const CHANGE = `(?:${[
  `(?:insert|replace|upsert)${_}(?:(?:ignore|overwrite|or${_}\\w{1,20}|low_priority|delayed)${_})?into${_}${N}(?:\\s{0,50}\\(|${_}(?:values|select|default|with|set|as|table|function|partition|by|exec|overriding)\\b)`,
  `(?:insert|replace)${_}(?:ignore${_})?${N}(?:${_}|\\s{0,50}\\([^)]{0,200}\\)\\s{0,50})values\\s{0,50}\\(`,
  `insert${_}overwrite${_}(?:table|into)${_}${N}`,
  `update${_}(?:(?:only|ignore|top\\s{0,9}\\(\\d{1,9}\\)|or${_}\\w{1,20})${_})?${N}${_}(?:(?:as${_})?${N}${_})?set${_}${N}\\s{0,50}=`,
  `delete${_}(?:from${_}(?:only${_})?${N}(?:${ENDS}|${_}(?:where|using|as|returning|limit|order|${N}${_}(?:where|using))\\b)|${N}${_}(?:where\\b|from${_}${N}${_}(?:(?:as${_})?${N}${_})?(?:where|(?:inner${_}|left${_}|right${_}|cross${_})?join)\\b))`,
  `delete${_}(?:top\\s{0,9}\\(|(?:(?:low_priority|quick|ignore)${_}){1,3}from\\b)`,
  `merge${_}into${_}${N}${_}(?:as|using|${N}${_}using)\\b`,
  `truncate${_}(?:table${_}${N}|(?:only${_})?${N}${_}(?:cascade|(?:restart|continue)${_}identity)\\b)`,
  `create${_}(?:or${_}replace${_})?(?:(?:temp|temporary|unlogged|external|foreign|virtual|global|local|transient)${_}){0,3}table${_}${IF}${N}(?:\\s{0,50}\\(|${_}(?:as|like|using|partition|clone)\\b)`,
  `create${_}(?:(?:unique|clustered|nonclustered|fulltext|spatial)${_}){0,2}index${_}(?:concurrently${_})?${IF}(?:${N}${_})?on${_}${N}`,
  `create${_}(?:or${_}(?:replace|alter)${_})?(?:(?:materialized|recursive|temp|temporary|secure|definer|constraint|event)${_}){0,2}(?:view|function|procedure|proc|trigger|rule|policy|type|aggregate|operator|event)${_}${IF}${N}(?:\\s{0,50}\\(|${_}(?:as|on|before|after|instead|returns|language|with|is|begin|for)\\b)`,
  `(?:create|drop|alter)${_}(?:login|user|role|group|schema|database|extension|sequence|domain|server|publication|subscription|tablespace|language|collation|type|stage|warehouse|share)${_}${IF}${N}(?:${ENDS}|${_}(?:with|identified|authorization|increment|as|owner|cascade|restrict|password|superuser|nologin|createdb|createrole|reset|bypassrls|character|comment|(?:in|from|for|to)${_}(?:login|role|group|user|database|schema|share|external|certificate|sequence)|(?:set|add|rename|start|login|type)(?:${_}(?:to|with|value|member|attribute|password|constraint|default|schema)\\b|${ENDS}|${_}${N}\\s{0,50}(?:=|to\\b)))\\b)`,
  `drop${_}(?:(?:materialized|foreign|external|temporary)${_})?(?:table|view|index|function|procedure|trigger|policy|rule|event|aggregate|owned${_}by)${_}(?:concurrently${_})?${IF}${N}(?:${ENDS}|${_}(?:cascade|restrict|on|purge|force)\\b)`,
  `alter${_}(?:(?:materialized|foreign|external)${_})?(?:table|view|index|function|procedure|trigger|policy|default${_}privileges|system)${_}${IF}(?:only${_})?(?:${N}${_})?(?:\\([^)]{0,200}\\)${_})?(?:add|drop|rename|alter|set|owner|enable|disable|modify|change|replace|truncate|unset|as|with|check|nocheck|attach|detach|force|no${_}force|inherit|validate|grant|revoke|reset|convert|engine)\\b`,
  `(?:grant|revoke)${_}[\\w ,()*]{1,200}${_}(?:on|to|from)${_}${N}`,
  `call${_}${N}\\s{0,50}\\(`,
  `(?:exec|execute)\\s{0,50}\\(\\s{0,50}(?:n?'|@)`,
  `(?:exec|execute)${_}(?:xp_|sp_|immediate\\b|dbo\\.|@|${N}(?:${ENDS}|${_}@|${_}'))`,
  `do${_}(?:language${_}\\w{1,20}${_})?(?:\\$|')`,
  `copy${_}(?:\\(\\s{0,50}(?:select|with)\\b|${N}(?:\\s{0,50}\\([^)]{0,200}\\))?${_}(?:from|to)${_}(?:stdin|stdout|program|['@$]))`,
  `prepare${_}${N}${_}from${_}['@]`,
  `(?:backup|restore)${_}(?:database|log)${_}${N}${_}(?:to|from)\\b`,
  `export${_}(?:database${_}'|data${_}options\\s{0,50}\\()`,
  `set${_}password${_}(?:for\\b|=)`,
  `pragma${_}${N}\\s{0,50}=`,
  `load${_}'`,
  `refresh${_}materialized${_}view`,
  `select${_}[^;]{1,500}${_}into${_}(?:outfile|dumpfile|#|temp|temporary|unlogged|table)\\b`,
  `load${_}data${_}(?:(?:local|concurrent|low_priority|overwrite)${_})?(?:infile|inpath|into)\\b`, `attach${_}(?:database${_})?'`, `bulk${_}insert${_}${N}${_}from${_}['@]`, `lock${_}tables?${_}`,
].join('|')})`;
const WRITES = new RegExp(`(?:^|[;\\n(]|\\*\\/)[ \\t(]{0,50}${CHANGE}`, 'i');
/** After these a statement needs no `;` in front of it: `IF 1=1 DROP …`, `USE prod DELETE …`, `SELECT 1 DROP …`. */
const FRAMED = new RegExp(`^[ (]{0,50}(?:begin|commit|rollback|save|return|waitfor|values|show|desc|describe|if|use|set|while|declare|select|with|explain|print|\\w{1,60}:)\\s[^]*?\\b${CHANGE}`, 'i');
/** Two words that are not written this way in a search, after a verb that is an English word too. */
const LOUD = /(?:^|[;\n(]|\*\/)[ \t(]{0,50}(?:TRUNCATE|EXEC|VACUUM|REINDEX|SHUTDOWN|KILL|RENAME TABLE|COMMENT ON|SET (?:ROLE|SESSION|GLOBAL|PERSIST))\s{1,50}[\w."`[]/;
/** Ends a transaction and goes on: some servers trust in one that only reads. */
const LEAVES = /^(?:commit|rollback|end)(?: \w{1,20})?\s?;\s?(?!select\b|begin\b|start\b|commit\b|rollback\b|end\b)\w/i;
/** Built like a statement, though its first words do not tell or are written in a way not listed above: `SELECT f(1)`, `WITH x AS (DELETE …`. */
const STATEMENT = /^(?:select\s[^]*(?:[=*;]|[\w\]"`]\(|\b(?:insert|update|delete|drop|alter|create|truncate|exec|grant|revoke|copy|merge|call)\s)|with\s+(?:recursive\s+)?[\w."`[\]]{1,200}\s*(?:\([^()]{0,1000}\)\s*)?as\s+(?:(?:not\s+)?materialized\s+)?\(|explain\s+(?:\(|analyze\s|verbose\s)|(?:insert|update|delete|merge|create|alter|drop|truncate|grant|revoke|exec|execute|call|rename|comment|vacuum|reindex|lock)\s+[^\s=][^]*[=;@\n]|if\s+(?:not\s+)?(?:exists\s*\(|object_id\s*\(|@)|declare\s+@)/i;
/** Statements of their own that only look or only frame others. */
const FRAME = /^(?:begin(?:\s+(?:transaction|work))?|start\s+transaction(?:\s+read\s+only)?|commit|rollback|end|show\s+[\w. ]{1,100}|desc(?:ribe)?\s+(?:table\s+)?[\w.]{1,200}|pragma\s+(?:table_info|table_list|index_list|foreign_key_list|database_list)(?:\([\w'"]{0,200}\))?)\s*;?\s*$/i;

/** The text without comments: they may stand between any two words. MySQL runs what is in one that starts with `!`. */
function uncommented(sql: string): string {
  const end = sql.lastIndexOf('*/') + 2; // past the last end every start would look through the rest of the text
  return end > 1 ? sql.slice(0, end).replace(/\/\*(M?!)?\d{0,6}([^]*?)\*\//g, (_all, runs: string | undefined, inside: string) => (runs ? ` ${inside} ` : ' ')) + sql.slice(end) : sql;
}

/** Without comments in comments, which Postgres and SQL Server know. */
function unnested(sql: string): string {
  let text = sql;
  for (let i = 0; i < 5; i++) {
    const next = text.replace(/\/\*(?!M?!)(?:(?!\/\*|\*\/)[^])*\*\//g, ' ');
    if (next === text) break;
    text = next;
  }
  return text;
}

/** Names as the patterns below expect them: "my users", `users` and [users] without the quotes, and every letter one of a to z. */
const plainNames = (sql: string): string =>
  sql.replace(/"([^"\n]{1,200})"|`([^`\n]{1,200})`|\[([^\]\n]{1,200})\]/g, (_all, a?: string, b?: string, c?: string) => ` ${(a ?? b ?? c)!.replace(/[^\p{L}\p{N}_]+/gu, '_')} `)
    .replace(/\s*\.\s*(?=\w)/g, '.').replace(/(?![a-z\d_])[\p{L}\p{N}]/giu, 'x');

/** One space or line break for many, so that none is too long for the patterns above. */
const plainSpaces = (sql: string): string => sql.replace(/[\s\ufeff]+/g, (x) => (/[\r\n]/.test(x) ? '\n' : ' ')).trim();

/**
 * The same in fewer words, for text that is known to be SQL by where it goes or by the patterns above: `DELETE users`, `ALTER TABLE users DROP email`. Not the names of rights and events
 * (GRANT DELETE ON, ON DELETE CASCADE, BEFORE DELETE), nor the parts of a table that hold no data.
 */
const LOSES_SQL = /(?<!\b(?:on|for|or|before|after|of|with|grant|revoke) |, ?)\bdelete (?!on\b|or\b)[\w(]|\bdrop (?:\w+ ){0,2}(?:table|keyspace)\b|\balter table [^;]{1,300}\b(?:drop|truncate) (?!constraint\b|default\b|not\b|index\b|key\b|primary\b|foreign\b|check\b|trigger\b|policy\b|identity\b|expression\b)\w|\bor replace (?:\w+ )?table\b|\binsert overwrite\b|\breset master\b|\bpurge (?:binary|master) logs\b/i;
/** Words that a statement which surely changes something starts with, beside those of ACTS. */
const BEGINS = /(?:^|[;\n]) *(?:replace(?! ?\()|shutdown|kill|attach|prepare|load|install|backup|restore|rename|disable|enable|flush|reset (?:master|slave|replica)|purge|vacuum|reindex|refresh|comment|notify|undrop|security|pragma \w+ ?=|set password)\b/i;
/** Without what is between quotes: a value, not a word of the statement. */
const unquoted = (sql: string): string => sql.replace(/'[^']*'/g, " '' ");
/** Rows or whole tables are gone after it. */
const LOSES = /\b(?:drop (?:external |foreign |temporary )?(?:table|schema|database|column|owned|tablespace)|truncate(?: table)?|delete from)\s["`[\w]/i;

/** 'doubt': everything that may do more than read; 'change': only what surely does; 'loss': only what takes rows or tables away. */
export type Ask = 'doubt' | 'change' | 'loss';

function acts(sql: string, takes: Takes, ask: Ask): boolean {
  if (takes === 'words' || !sql.trim() || onlyReads(sql)) return false;
  const said = uncommented(unnested(sql));
  const ways = [sql, uncommented(sql), said.replace(/--[^\n]*/g, ' '), said.replace(/(?:--|#)[^\n]*/g, ' ')].map(plainSpaces);
  const clean = ways.slice(2).flatMap((x) => [x, plainSpaces(plainNames(x))]); // no comments
  ways.push(plainSpaces(plainNames(ways[1]!)), ...clean);
  const words = clean.map(unquoted); // nor values
  const loses = ask === 'loss' && ways.some((x) => LOSES.test(x.replaceAll('\n', ' ')));
  if (ask === 'loss' && !loses && !words.some((x) => LOSES_SQL.test(x.replaceAll('\n', ' ')))) return false;
  // Where the text is surely SQL no search can be mistaken for it.
  if (takes === 'sql' && (ask === 'loss' || (ask === 'change' && words.some((x) => ACTS_ALONE.test(x) || BEGINS.test(x))))) return true;
  if (ways.some((x) => WRITES.test(x) || FRAMED.test(x) || LOUD.test(x) || LEAVES.test(x))) return true;
  if (ask === 'change' || (ask === 'loss' && !loses)) return false;
  const bare = ways[1]!.replace(/^(?:\s|\(|--[^\n]*(?:\n|$)|#[^\n]*(?:\n|$))+/, '');
  if (!bare.trim() || (FRAME.test(bare) && !ACTS_WORD.test(bare))) return false;
  return takes === 'sql' || STATEMENT.test(bare);
}
const ACTS_WORD = new RegExp(`\\b(?:${[...ACTS].join('|')})\\b`, 'i');
/** Not where it is the name of a column: c.call, `call = 1`. */
const ACTS_ALONE = new RegExp(`(?<!\\.)\\b(?:${[...ACTS].filter((w) => !/^(?:PROCEDURE|UESCAPE)$/.test(w)).join('|')})\\b(?! ?[.,=<>)])`, 'i');

/** Programs that send SQL from a command line to a database: psql -c "DROP TABLE users". Asked about only when rows or tables are lost. */
const DATABASE = /\b(?:psql|mysql|mariadb|sqlite3|sqlcmd|clickhouse(?:-client)?|duckdb|(?:pg|my|lite)cli|cockroach|usql|sqlplus|snow(?:sql)?|cqlsh|trino|bq|wrangler|turso|supabase|prisma|execute-statement)\b/i;
/** What only looks for a text, says it or keeps it: grep -rn "DROP TABLE" psql/, git commit -m "mysql: DELETE FROM is slow". */
const TALKS = /^(?:(?:\S*\/)?(?:[ef]?grep|rg|echo|printf|cat|tee|head|tail|which)|git (?:commit|log|grep|show|tag)|gh (?:issue|pr|release) \w+)(?= |$)/;
/** Whether the database program is only named there. Not where a shell or a program of the project may get the text and run it. */
function onlyNamed(line: string): boolean {
  if (/\$\(|`|[<>]\(/.test(line)) return false;
  return shellCommands(withoutTexts(line, new Map())).commands.every((c) => {
    const words = c.words.map((w) => w.text);
    const at = programAt(words);
    if (words.slice(0, at).some((w) => w.startsWith('$'))) return false; // $X may be a program that runs the text
    const command = words.slice(at).join(' ');
    return TALKS.test(command) || (!c.piped && !DATABASE.test(command) && /^[\w-]+(?<!sh|eval|exec|source|xargs|parallel)(?= |$)/.test(command));
  });
}
/**
 * Whether a call carries SQL that does more than read, or may. `takes` is what `sqlArguments` found for the tool.
 */
export function changesBySql(args: unknown, takes?: ReadonlyMap<string, Takes>, ask: Ask = 'doubt'): boolean {
  const walk = (value: unknown, key: string, depth: number): boolean => {
    if (depth > 5) return false;
    if (typeof value === 'string') {
      const kind = (depth <= 2 ? takes?.get(key) : undefined) ?? (NAMED_SQL.test(key) ? 'sql' : MAY_BE_SQL.test(key) ? 'open' : undefined);
      if (kind) return acts(value, kind, ask);
      if (!/^(?:args|arguments|params|parameters|input)$/i.test(key) || !/^\s*[[{]/.test(value)) return false;
      try {
        return walk(JSON.parse(value), key, depth + 1);
      } catch {
        return false;
      }
    }
    if (Array.isArray(value)) return value.some((x) => walk(x, key, depth + 1));
    return Object.entries(record(value)).some(([k, x]) => walk(x, TEXT_OF.test(k) && (NAMED_SQL.test(key) || MAY_BE_SQL.test(key)) ? key : k, depth + 1));
  };
  return walk(args, '', 0) || withLines(args).some(([key, line]) => COMMAND_ARG.test(key) && DATABASE.test(line) && [line, line.replace(/""|''/g, '')].some((x) => acts(x, 'sql', 'loss')) && !onlyNamed(line));
}

/** Balanced, and with nothing in quotes that could count otherwise in another database. The closing bracket is the end: no AS SELECT, no ENGINE=, no second statement. */
const PIECE = `[^()'"\`[\\]\\\\;#]|"\\w+"|\`\\w+\`|'[\\w .:-]*'`;
const ONE_TABLE = new RegExp(`^\\s*create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:\\w+\\.)?(?:\\w+|"\\w+"|\`\\w+\`)\\s*\\((?:${PIECE}|\\((?:${PIECE}|\\((?:${PIECE})*\\))*\\))*\\)\\s*;?\\s*$`, 'i');

/**
 * What a new table does not need. A client may cut the text where the database does not, as at a line with GO; and a default that
 * reads a file or sends something does so later, when a row is put in.
 */
const NOT_OF_A_TABLE = /\b(?:select|drop|delete|truncate|insert|update|alter|create|replace|exec|execute|grant|revoke|merge|copy|attach|detach|load|into|go|pg_\w+|lo_\w+|dblink\w*|query_to_xml\w*|[sx]p_\w+|load_\w+|readfile|writefile|setval|set_config|openrowset|sys_\w+)\b|--|\/\*|\$\$/i;

/** Whether a tool named for making a table (`create_table`) makes one new, empty table and nothing else: the yes to the tool was a yes to that. */
export function onlyMakesTable(name: string, args: unknown): boolean {
  const [sql, ...more] = Object.values(record(args));
  name = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  if (!/(?:^|[_.-])create[_-]?table$/i.test(name) || /drop|delete|replace|truncate/i.test(name) || more.length || typeof sql !== 'string' || sql.length > 20_000) return false;
  const own = sql.replace(/^\s*create\b/i, '').replace(/\bon\s+(?:delete|update)\s+(?:cascade|restrict|no\s+action|set\s+(?:null|default)|current_timestamp)\b/gi, '');
  return !NOT_OF_A_TABLE.test(own) && ONE_TABLE.test(sql);
}
