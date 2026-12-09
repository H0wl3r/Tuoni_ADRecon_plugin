package com.example.tuoni.command.adrecon;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal, dependency-free JSON parser that yields Java object graphs
 * ({@code Map<String,Object>}, {@code List<Object>}, {@code String},
 * {@code Long}/{@code Double}, {@code Boolean}, {@code null}).
 *
 * <p>It is intentionally small rather than pulling a parser library into the
 * distributed plugin. It is used in exactly two places: validating the
 * operator-supplied configuration before the managed exec-unit receives it, and
 * summarising the managed exec-unit's JSON result for the text result.
 */
final class AdreconJson {
  private final String s;
  private int i;

  private AdreconJson(String s) {
    this.s = s;
  }

  /** Parses a complete JSON document, rejecting any trailing characters. */
  static Object parse(String text) {
    if (text == null) {
      throw new IllegalArgumentException("JSON text is null");
    }
    AdreconJson p = new AdreconJson(text);
    p.ws();
    Object value = p.value();
    p.ws();
    if (p.i != p.s.length()) {
      throw new IllegalArgumentException("Trailing characters at offset " + p.i);
    }
    return value;
  }

  private Object value() {
    char c = peek();
    switch (c) {
      case '{':
        return object();
      case '[':
        return array();
      case '"':
        return string();
      case 't':
      case 'f':
        return booleanValue();
      case 'n':
        return nullValue();
      default:
        return number();
    }
  }

  private char peek() {
    if (i >= s.length()) {
      throw new IllegalArgumentException("Unexpected end of JSON");
    }
    return s.charAt(i);
  }

  private void expect(char c) {
    if (i >= s.length() || s.charAt(i) != c) {
      throw new IllegalArgumentException("Expected '" + c + "' at offset " + i);
    }
    i++;
  }

  private Map<String, Object> object() {
    expect('{');
    Map<String, Object> map = new LinkedHashMap<>();
    ws();
    if (peek() == '}') {
      i++;
      return map;
    }
    while (true) {
      ws();
      String key = string();
      ws();
      expect(':');
      ws();
      map.put(key, value());
      ws();
      char c = peek();
      if (c == '}') {
        i++;
        return map;
      }
      if (c != ',') {
        throw new IllegalArgumentException("Expected ',' or '}' at offset " + i);
      }
      i++;
    }
  }

  private List<Object> array() {
    expect('[');
    List<Object> list = new ArrayList<>();
    ws();
    if (peek() == ']') {
      i++;
      return list;
    }
    while (true) {
      ws();
      list.add(value());
      ws();
      char c = peek();
      if (c == ']') {
        i++;
        return list;
      }
      if (c != ',') {
        throw new IllegalArgumentException("Expected ',' or ']' at offset " + i);
      }
      i++;
    }
  }

  private String string() {
    expect('"');
    StringBuilder sb = new StringBuilder();
    while (true) {
      if (i >= s.length()) {
        throw new IllegalArgumentException("Unterminated string");
      }
      char c = s.charAt(i++);
      if (c == '"') {
        break;
      }
      if (c != '\\') {
        sb.append(c);
        continue;
      }
      if (i >= s.length()) {
        throw new IllegalArgumentException("Dangling escape in string");
      }
      char e = s.charAt(i++);
      switch (e) {
        case '"':
          sb.append('"');
          break;
        case '\\':
          sb.append('\\');
          break;
        case '/':
          sb.append('/');
          break;
        case 'b':
          sb.append('\b');
          break;
        case 'f':
          sb.append('\f');
          break;
        case 'n':
          sb.append('\n');
          break;
        case 'r':
          sb.append('\r');
          break;
        case 't':
          sb.append('\t');
          break;
        case 'u':
          if (i + 4 > s.length()) {
            throw new IllegalArgumentException("Truncated unicode escape");
          }
          sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
          i += 4;
          break;
        default:
          throw new IllegalArgumentException("Invalid escape '\\'" + e);
      }
    }
    return sb.toString();
  }

  private Boolean booleanValue() {
    if (s.startsWith("true", i)) {
      i += 4;
      return Boolean.TRUE;
    }
    if (s.startsWith("false", i)) {
      i += 5;
      return Boolean.FALSE;
    }
    throw new IllegalArgumentException("Invalid boolean literal at offset " + i);
  }

  private Object nullValue() {
    if (s.startsWith("null", i)) {
      i += 4;
      return null;
    }
    throw new IllegalArgumentException("Invalid null literal at offset " + i);
  }

  private Object number() {
    int start = i;
    boolean isDouble = false;
    if (i < s.length() && (s.charAt(i) == '-' || s.charAt(i) == '+')) {
      i++;
    }
    while (i < s.length()) {
      char c = s.charAt(i);
      if (c >= '0' && c <= '9') {
        i++;
      } else if (c == '.' || c == 'e' || c == 'E') {
        isDouble = true;
        i++;
        if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
          i++;
        }
      } else {
        break;
      }
    }
    String token = s.substring(start, i);
    if (token.isEmpty() || token.equals("-") || token.equals("+")) {
      throw new IllegalArgumentException("Invalid number at offset " + start);
    }
    try {
      return isDouble ? (Object) Double.parseDouble(token) : (Object) Long.parseLong(token);
    } catch (NumberFormatException ex) {
      return Double.parseDouble(token);
    }
  }

  private void ws() {
    while (i < s.length()) {
      char c = s.charAt(i);
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        i++;
      } else {
        break;
      }
    }
  }
}
