using System.Collections.Generic;
using System.Text;

namespace AdreconCommandExecUnit
{
    /// <summary>
    /// Minimal JSON writer for the recon result document. Values are restricted to
    /// the normalized types produced by LdapRecon (string, long, bool, List&lt;object&gt;,
    /// Dictionary&lt;string, object&gt; and null). No external serializer dependency.
    /// </summary>
    internal static class JsonWriter
    {
        public static string Serialize(object value)
        {
            var sb = new StringBuilder();
            WriteValue(sb, value, 0);
            return sb.ToString();
        }

        private static void WriteValue(StringBuilder sb, object value, int depth)
        {
            if (value == null)
            {
                sb.Append("null");
                return;
            }
            if (value is bool b)
            {
                sb.Append(b ? "true" : "false");
                return;
            }
            if (value is string s)
            {
                WriteString(sb, s);
                return;
            }
            if (value is long || value is int)
            {
                sb.Append(value.ToString());
                return;
            }
            if (value is Dictionary<string, object> dict)
            {
                WriteObject(sb, dict, depth);
                return;
            }
            if (value is List<object> list)
            {
                WriteArray(sb, list, depth);
                return;
            }
            // Fallback: render as a JSON string so unexpected types never break framing.
            WriteString(sb, value.ToString());
        }

        private static void WriteObject(StringBuilder sb, Dictionary<string, object> dict, int depth)
        {
            if (dict.Count == 0)
            {
                sb.Append("{}");
                return;
            }
            sb.Append("{\n");
            string childPad = Pad(depth + 1);
            string closePad = Pad(depth);
            bool first = true;
            foreach (var kv in dict)
            {
                if (!first) sb.Append(",\n");
                first = false;
                sb.Append(childPad);
                WriteString(sb, kv.Key);
                sb.Append(": ");
                WriteValue(sb, kv.Value, depth + 1);
            }
            sb.Append("\n").Append(closePad).Append('}');
        }

        private static void WriteArray(StringBuilder sb, List<object> list, int depth)
        {
            if (list.Count == 0)
            {
                sb.Append("[]");
                return;
            }
            sb.Append("[\n");
            string childPad = Pad(depth + 1);
            string closePad = Pad(depth);
            bool first = true;
            foreach (var item in list)
            {
                if (!first) sb.Append(",\n");
                first = false;
                sb.Append(childPad);
                WriteValue(sb, item, depth + 1);
            }
            sb.Append("\n").Append(closePad).Append(']');
        }

        private static string Pad(int depth)
        {
            return new string(' ', depth * 2);
        }

        private static void WriteString(StringBuilder sb, string s)
        {
            if (s == null)
            {
                sb.Append("null");
                return;
            }
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20)
                            sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else
                            sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
