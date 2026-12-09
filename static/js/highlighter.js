/**
 * Lightweight, zero-dependency, XSS-safe syntax highlighter.
 * Builds DOM nodes directly (never uses innerHTML) and never executes code.
 */

const KEYWORDS = {
  python: new Set([
    "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del",
    "elif", "else", "except", "False", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "None", "nonlocal", "not", "or", "pass", "raise", "return",
    "True", "try", "while", "with", "yield",
  ]),
  javascript: new Set([
    "async", "await", "break", "case", "catch", "class", "const", "continue", "debugger",
    "default", "delete", "do", "else", "export", "extends", "false", "finally", "for",
    "function", "if", "import", "in", "instanceof", "let", "new", "null", "return",
    "super", "switch", "this", "throw", "true", "try", "typeof", "undefined", "var",
    "void", "while", "yield",
  ]),
  typescript: new Set([
    "abstract", "any", "as", "async", "await", "boolean", "break", "case", "catch", "class",
    "const", "continue", "declare", "default", "do", "else", "enum", "export", "extends",
    "false", "finally", "for", "from", "function", "if", "implements", "import", "in",
    "interface", "is", "keyof", "let", "module", "namespace", "never", "new", "null",
    "number", "private", "protected", "public", "readonly", "return", "static", "string",
    "super", "switch", "this", "throw", "true", "try", "type", "typeof", "undefined",
    "unknown", "var", "void", "while",
  ]),
  java: new Set([
    "abstract", "boolean", "break", "byte", "case", "catch", "char", "class", "const",
    "continue", "default", "do", "double", "else", "enum", "extends", "false", "final",
    "finally", "float", "for", "if", "implements", "import", "instanceof", "int",
    "interface", "long", "new", "null", "package", "private", "protected", "public",
    "return", "short", "static", "super", "switch", "synchronized", "this", "throw",
    "throws", "true", "try", "var", "void", "while",
  ]),
  c: new Set([
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
    "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
    "NULL", "register", "restrict", "return", "short", "signed", "sizeof", "static",
    "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while",
  ]),
  cpp: new Set([
    "alignas", "auto", "bool", "break", "case", "catch", "char", "class", "const",
    "constexpr", "continue", "default", "delete", "do", "double", "else", "enum",
    "explicit", "extern", "false", "final", "float", "for", "friend", "if", "inline",
    "int", "long", "namespace", "new", "noexcept", "nullptr", "operator", "override",
    "private", "protected", "public", "return", "short", "sizeof", "static", "struct",
    "switch", "template", "this", "throw", "true", "try", "typedef", "typename", "using",
    "virtual", "void", "while",
  ]),
  csharp: new Set([
    "abstract", "as", "async", "await", "base", "bool", "break", "byte", "case", "catch",
    "char", "class", "const", "continue", "decimal", "default", "delegate", "do", "double",
    "else", "enum", "false", "finally", "float", "for", "foreach", "if", "in", "int",
    "interface", "internal", "is", "lock", "long", "namespace", "new", "null", "object",
    "override", "private", "protected", "public", "readonly", "record", "return", "sealed",
    "static", "string", "struct", "switch", "this", "throw", "true", "try", "using", "var",
    "virtual", "void", "while",
  ]),
  rust: new Set([
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
    "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super",
    "trait", "true", "type", "unsafe", "use", "where", "while",
  ]),
  sql: new Set([
    "ALL", "AND", "AS", "ASC", "BETWEEN", "BY", "CASE", "CREATE", "DELETE", "DESC",
    "DISTINCT", "DROP", "ELSE", "END", "EXISTS", "FROM", "GROUP", "HAVING", "IN",
    "INDEX", "INNER", "INSERT", "INTO", "IS", "JOIN", "KEY", "LEFT", "LIKE", "LIMIT",
    "NOT", "NULL", "ON", "OR", "ORDER", "OUTER", "PRIMARY", "RIGHT", "SELECT", "SET",
    "TABLE", "THEN", "UNION", "UPDATE", "VALUES", "WHEN", "WHERE",
    "all", "and", "as", "asc", "between", "by", "case", "create", "delete", "desc",
    "distinct", "drop", "else", "end", "exists", "from", "group", "having", "in",
    "index", "inner", "insert", "into", "is", "join", "key", "left", "like", "limit",
    "not", "null", "on", "or", "order", "outer", "primary", "right", "select", "set",
    "table", "then", "union", "update", "values", "when", "where",
  ]),
  bash: new Set([
    "case", "do", "done", "echo", "elif", "else", "esac", "export", "fi", "for",
    "function", "if", "in", "local", "read", "return", "select", "set", "then", "until",
    "while",
  ]),
  powershell: new Set([
    "begin", "break", "catch", "class", "continue", "do", "else", "elseif", "end",
    "enum", "exit", "filter", "finally", "for", "foreach", "function", "if", "in",
    "param", "process", "return", "switch", "throw", "trap", "try", "until", "while",
    "$true", "$false", "$null",
  ]),
  json: new Set(["true", "false", "null"]),
  css: new Set(["important", "from", "to", "inherit", "initial", "unset", "none", "auto"]),
  html: new Set(),
};

function appendToken(frag, text, cls) {
  if (!text) return;
  if (!cls) {
    frag.appendChild(document.createTextNode(text));
    return;
  }
  const span = document.createElement("span");
  span.className = `tok-${cls}`;
  span.textContent = text;
  frag.appendChild(span);
}

/**
 * Highlight source code into a DocumentFragment of safe Text/Span nodes.
 */
export function highlightCode(code, language = "plaintext") {
  const frag = document.createDocumentFragment();
  if (!code || language === "plaintext") {
    frag.appendChild(document.createTextNode(code || ""));
    return frag;
  }

  const kwSet = KEYWORDS[language] || new Set();
  const hashCommentLang = language === "python" || language === "bash" || language === "powershell";
  const dashCommentLang = language === "sql";

  // Combined tokenizer regex
  const tokenRe =
    language === "html"
      ? /(<!--[\s\S]*?-->|<\/?[a-zA-Z0-9-]+|\/?>|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\s+|[a-zA-Z0-9-]+=?)/g
      : /(\/\*[\s\S]*?\*\/|\/\/[^\n]*|#[^\n]*|--[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\$[a-zA-Z_]\w*|\b[A-Za-z_]\w*\b)/g;

  let lastIdx = 0;
  let match;

  while ((match = tokenRe.exec(code)) !== null) {
    if (match.index > lastIdx) {
      appendToken(frag, code.slice(lastIdx, match.index), null);
    }

    const tok = match[0];
    let cls = null;

    if (language === "html") {
      if (tok.startsWith("<!--")) cls = "comment";
      else if (tok.startsWith("<") || tok === ">" || tok === "/>") cls = "tag";
      else if (tok.startsWith('"') || tok.startsWith("'")) cls = "string";
      else if (tok.endsWith("=")) cls = "attr";
    } else if (
      tok.startsWith("/*") ||
      tok.startsWith("//") ||
      (hashCommentLang && tok.startsWith("#")) ||
      (dashCommentLang && tok.startsWith("--"))
    ) {
      cls = "comment";
    } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith("`")) {
      cls = "string";
    } else if (/^\d/.test(tok)) {
      cls = "number";
    } else if (kwSet.has(tok)) {
      cls = "keyword";
    } else if (tok.startsWith("$")) {
      cls = "var";
    }

    appendToken(frag, tok, cls);
    lastIdx = tokenRe.lastIndex;
  }

  if (lastIdx < code.length) {
    appendToken(frag, code.slice(lastIdx), null);
  }
  return frag;
}
