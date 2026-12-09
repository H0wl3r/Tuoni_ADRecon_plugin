package com.example.tuoni.command.adrecon;

import com.shelldot.tuoni.plugin.sdk.command.ExecUnit;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultEditor;
import com.shelldot.tuoni.plugin.sdk.common.*;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.SerializationException;
import com.shelldot.tuoni.plugin.sdk.payload.PayloadType;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Runs in the Docker Java build against the freshly compiled execution resources.
 * Does not load native code or establish host IPC/lifecycle correctness. */
public final class ExecUnitFormatsCheck {
  private static final byte[] CONFIG = new byte[0];

  public static void main(String[] args) throws Exception {
    for (String name : new String[] {"command"}) {
      for (OperatingSystem os : OperatingSystem.values()) {
        for (Architecture arch : Architecture.values()) {
          Set<ExecUnitType> expected = os == OperatingSystem.WINDOWS
                  && (arch == Architecture.X86 || arch == Architecture.X64)
              ? Set.of(ExecUnitType.DOTNET_DLL, ExecUnitType.DOTNET_EXE)
              : os == OperatingSystem.LINUX && arch == Architecture.X64
                  ? Set.of() : Set.of();
          require(supported(os, arch).equals(expected), "Supported formats: " + os + "/" + arch);
          for (ExecUnitType type : ExecUnitType.values()) {
            if (!expected.contains(type)) {
              try {
                generate(name, os, arch, type, "TESTPIPE1");
                throw new AssertionError("Accepted unsupported " + os + "/" + arch + "/" + type);
              } catch (SerializationException expectedFailure) {
                // Reject the combination before accessing an unrelated resource.
              }
              continue;
            }
            // Managed formats must allow pipe names longer than the shellcode marker.
            String pipe = type == ExecUnitType.SHELLCODE_NATIVE ? "TESTPIPE1" : "a-long-managed-pipe-name";
            ExecUnit unit = generate(name, os, arch, type, pipe);
            require(unit.type() == type && unit.ipcType() == PluginIpcType.NAMED_PIPE, "Execunit metadata");
            require(unit.code().position() == 0 && unit.code().hasRemaining(), "Code buffer bounds");
            require(unit.configuration().position() == 0, "Configuration position");
            require(Arrays.equals(bytes(unit.configuration()), CONFIG), "Configuration changed by format");
            String resource = switch (type) {
              case DOTNET_DLL -> "/command-adrecon.dotnet_dll";
              case DOTNET_EXE -> "/command-adrecon.dotnet_exe";
              case SHELLCODE_NATIVE -> "/command-adrecon.shellcode";
              case NATIVE_LIB -> os == OperatingSystem.WINDOWS
                  ? (arch == Architecture.X86 ? "/command-adrecon.native32_dll" : "/command-adrecon.native64_dll")
                  : "/command-adrecon-linux.native64_so";
            };
            byte[] original = resource(resource);
            byte[] code = bytes(unit.code());
            if (type == ExecUnitType.SHELLCODE_NATIVE) {
              require(unit.entrypoint() == null, "Shellcode entrypoint");
              require(!Arrays.equals(code, original), "Shellcode was not patched");
              require(contains(code, pipe.getBytes(StandardCharsets.UTF_16LE)), "Patched pipe missing");
              require(!contains(code, "QQQWWWEEE".getBytes(StandardCharsets.UTF_16LE)), "Unpatched pipe remains");
            } else {
              require(Arrays.equals(code, original), "Loader resource was modified: " + resource);
              if (type == ExecUnitType.DOTNET_DLL || type == ExecUnitType.DOTNET_EXE) {
                verifyManagedPe(code, type == ExecUnitType.DOTNET_DLL);
                String entrypoint = type == ExecUnitType.DOTNET_DLL
                    ? new String(resource(resource + "_method"), StandardCharsets.UTF_8).trim() : null;
                require(java.util.Objects.equals(entrypoint, unit.entrypoint()), "DLL entrypoint metadata");
              } else if (os == OperatingSystem.WINDOWS) {
                verifyNativePe(code, arch);
                require("start".equals(unit.entrypoint()), "Windows native entrypoint");
              } else {
                require(code.length > 20 && code[0] == 0x7f && code[1] == 'E'
                    && code[2] == 'L' && code[3] == 'F' && code[4] == 2, "Expected ELF64 library");
                require("run".equals(unit.entrypoint()), "Linux entrypoint");
              }
            }
            // Loading/generation must return independent code/configuration buffers.
            unit.code().put(0, (byte) 0);
            unit.configuration().position(unit.configuration().limit());
            ExecUnit again = generate(name, os, arch, type, pipe);
            require(Arrays.equals(code, bytes(again.code())), "Mutated shared artifact");
            require(again.configuration().position() == 0
                && Arrays.equals(CONFIG, bytes(again.configuration())), "Reused configuration cursor");
          }
        }
      }
    }
    checkFileResult();
    System.out.println("Execution format selection, PE roles, entrypoints and resource bytes verified.");
  }

  private static void checkFileResult() throws Exception {
    AdreconCommand command = new AdreconCommand(
        2, agent(OperatingSystem.WINDOWS, Architecture.X64), null, null);
    FileCapture capture = new FileCapture();
    byte[] sessions = "{}".getBytes(StandardCharsets.UTF_8);
    command.parseResult(frame(30, sessions, 0, sessions.length), true, null, capture.proxy());
    byte[] access = "[]".getBytes(StandardCharsets.UTF_8);
    for (int id : new int[] {10, 20, 21, 22, 23, 24, 25, 26})
      command.parseResult(frame(id, access, 0, access.length), true, null, capture.proxy());
    byte[] summary = "{}".getBytes(StandardCharsets.UTF_8);
    command.parseResult(frame(44, summary, 0, summary.length), true, null, capture.proxy());
    byte[] zip = "PK".getBytes(StandardCharsets.UTF_8);
    command.parseResult(frame(45, zip, 0, zip.length), true, null, capture.proxy());
    command.parseResult(ByteBuffer.allocate(0), true, null, capture.proxy());
    require(Arrays.equals(sessions, capture.file("ADRecon-Sessions.json")), "Sessions file bytes");
    require(Arrays.equals(access, capture.file("ADRecon-Domain.json")), "Domain inventory bytes");
    require(Arrays.equals(access, capture.file("ADRecon-Users.json")), "User inventory bytes");
    require(Arrays.equals(access, capture.file("ADRecon-Computers.json")), "Computer inventory bytes");
    require(Arrays.equals(access, capture.file("ADRecon-Groups.json")), "Group inventory bytes");
    require(Arrays.equals(access, capture.file("ADRecon-Trusts.json")), "Trust inventory bytes");
    require(Arrays.equals(access, capture.file("ADRecon-ServiceAccounts.json")), "Service-account bytes");
    require(Arrays.equals(access, capture.file("ADRecon-PasswordPolicies.json")), "Password-policy bytes");
    require(Arrays.equals(access, capture.file("ADRecon-GPOs.json")), "GPO bytes");
    require(Arrays.equals(summary, capture.file("ADRecon-Summary.json")), "Summary bytes");
    require(Arrays.equals(zip, capture.file("BloodHound.zip")), "BloodHound zip bytes");
    require(capture.commits == 11, "Ongoing file commits");
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'B', 'A', 'D', '1', 1}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 1}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 2}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 4}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 5}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 3}),  capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 32}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 33}), capture);
    expectMalformed(command, ByteBuffer.wrap(new byte[] {'A', 'D', 'F', '1', 99}), capture);
  }

  private static ByteBuffer frame(int id, byte[] value, int offset, int length) {
    ByteBuffer frame = ByteBuffer.allocate(length + 5);
    frame.put((byte) 'A').put((byte) 'D').put((byte) 'F').put((byte) '1').put((byte) id);
    frame.put(value, offset, length);
    return frame.flip();
  }

  private static void expectMalformed(AdreconCommand command, ByteBuffer value, FileCapture capture)
      throws Exception {
    try {
      command.parseResult(value, true, null, capture.proxy());
      throw new AssertionError("Accepted malformed file block");
    } catch (SerializationException expected) {
      // Expected.
    }
  }

  private static Set<ExecUnitType> supported(OperatingSystem os, Architecture arch) {
    return AdreconCommand.supportedTypes(metadata(os, arch));
  }

  private static ExecUnit generate(String name, OperatingSystem os, Architecture arch,
      ExecUnitType type, String pipe) throws Exception {
    return new AdreconCommand(1, agent(os, arch), null, null).generateExecUnit(type, pipe);
  }

  private static AgentMetadata metadata(OperatingSystem os, Architecture arch) {
    return AgentMetadata.builder(new java.util.UUID(0L, 1L))
        .os(os)
        .processArch(arch)
        .build();
  }

  private static AgentInfo agent(OperatingSystem os, Architecture arch) {
    return (AgentInfo) Proxy.newProxyInstance(AgentInfo.class.getClassLoader(),
        new Class<?>[] {AgentInfo.class}, (proxy, method, args) -> switch (method.getName()) {
          case "getLatestMetadata" -> metadata(os, arch);
          case "getType" -> AgentType.SHELLCODE_AGENT;
          default -> throw new AssertionError("Unexpected agent call: " + method);
        });
  }

  private static byte[] resource(String path) throws Exception {
    try (var input = ExecUnitFormatsCheck.class.getResourceAsStream(path)) {
      require(input != null, "Missing resource: " + path);
      return input.readAllBytes();
    }
  }

  private static byte[] bytes(ByteBuffer input) {
    byte[] result = new byte[input.remaining()];
    input.asReadOnlyBuffer().get(result);
    return result;
  }

  private static void verifyManagedPe(byte[] bytes, boolean dll) {
    require(bytes.length > 64 && bytes[0] == 'M' && bytes[1] == 'Z', "Expected PE image");
    ByteBuffer pe = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    int header = pe.getInt(0x3c);
    require(pe.getInt(header) == 0x4550, "PE signature");
    require(((pe.getShort(header + 22) & 0x2000) != 0) == dll, "PE DLL/EXE role");
    int optional = header + 24;
    int directory = optional + (pe.getShort(optional) == 0x20b ? 112 : 96);
    require(pe.getInt(directory + 14 * 8) != 0, "Missing CLR header");
  }

  private static void verifyNativePe(byte[] bytes, Architecture arch) {
    require(bytes.length > 64 && bytes[0] == 'M' && bytes[1] == 'Z', "Expected native PE image");
    ByteBuffer pe = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    int header = pe.getInt(0x3c);
    require(pe.getInt(header) == 0x4550, "Native PE signature");
    int machine = Short.toUnsignedInt(pe.getShort(header + 4));
    require(machine == (arch == Architecture.X86 ? 0x14c : 0x8664), "Native process architecture");
    require((pe.getShort(header + 22) & 0x2000) != 0, "Native PE must be a DLL");
    int optional = header + 24;
    int directories = optional + (arch == Architecture.X86 ? 96 : 112);
    require(pe.getInt(directories + 14 * 8) == 0, "Native DLL must not contain a CLR header");
  }

  private static boolean contains(byte[] bytes, byte[] value) {
    for (int offset = 0; offset <= bytes.length - value.length; offset++) {
      if (Arrays.equals(bytes, offset, offset + value.length, value, 0, value.length)) {
        return true;
      }
    }
    return false;
  }

  private static void require(boolean condition, String message) {
    if (!condition) throw new AssertionError(message);
  }

  private static final class FileCapture {
    final Map<String, ByteArrayOutputStream> outputs = new HashMap<>();
    int commits;

    CommandResultEditor proxy() {
      return (CommandResultEditor) Proxy.newProxyInstance(
          CommandResultEditor.class.getClassLoader(),
          new Class<?>[] {CommandResultEditor.class},
          (proxy, method, args) -> switch (method.getName()) {
            case "appendToFile" -> {
              String name = (String) args[0];
              ByteBuffer bytes = ((ByteBuffer) args[1]).slice();
              byte[] chunk = new byte[bytes.remaining()];
              bytes.get(chunk);
              ByteArrayOutputStream output = outputs.computeIfAbsent(name, ignored -> new ByteArrayOutputStream());
              output.write(chunk, 0, chunk.length);
              yield null;
            }
            case "commit" -> { commits++; yield null; }
            case "toString" -> "AdreconFileCapture";
            case "hashCode" -> System.identityHashCode(proxy);
            case "equals" -> proxy == args[0];
            default -> throw new AssertionError("Unexpected editor call: " + method.getName());
          });
    }

    byte[] file(String name) {
      ByteArrayOutputStream output = outputs.get(name);
      return output == null ? null : output.toByteArray();
    }
  }
}
