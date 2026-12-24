// Whether a call surely only reads a database: one SELECT in which every token is known to be harmless.
// It lifts a question, so it never looks for what is bad: what is not on a list here is asked about.
// The server's dialect is not known. A text that Postgres, MySQL, SQLite, BigQuery, Snowflake or SQL Server would cut into
// different tokens (a backslash before a quote, `#`, `--x`, /* */, [a name], $$, ''') is not one we can read, so it is asked about too.
// shortcut: a view, an operator, a cast or an overload that the user's own database defines can still run code of theirs; only the server could tell.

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
