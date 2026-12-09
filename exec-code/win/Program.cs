using System;
using System.IO;
using System.Text;
using ExecUnitUtils;

namespace AdreconCommandExecUnit
{
    public static class Program
    {
        private const int ResultBlockSize = 64 * 1024;
        // The Java plugin patches this UTF-16LE placeholder in the shellcode.
        private const string PipeNamePlaceholder = "QQQWWWEEE";

        // Reflection entry point for DOTNET_DLL; wait for all work before returning.
        public static void start(string[] args)
        {
            Main(args);
        }

        private static int Main(string[] args)
        {
#if TUONI_SHELLCODE
            string pipeName = PipeNamePlaceholder;
#else
            if (args == null || args.Length != 1 || string.IsNullOrWhiteSpace(args[0]))
                return 1;
            string pipeName = args[0];
#endif
            CommunicationNamedPipesCommand pipe = null;
            bool succeeded = false;
            int exitCode = 1;
            try
            {
                // Keep ownership local to this invocation, including failed startup.
                pipe = new CommunicationNamedPipesCommand(pipeName, null, null);
                byte[] configuration = Initialize(pipe);
                Execute(pipe, configuration);
                succeeded = true;
            }
            catch (Exception error)
            {
                if (pipe != null)
                {
                    try { pipe.sendError(Encoding.UTF8.GetBytes("ADRecon error: " + LdapRecon.DescribeError(error))); }
                    catch (Exception) { }
                }
            }
            finally
            {
                if (pipe != null)
                {
                    try
                    {
                        bool reported = Complete(pipe, succeeded);
                        exitCode = succeeded && reported ? 0 : 1;
                    }
                    catch (Exception) { exitCode = 1; }
                    finally { Cleanup(pipe); }
                }
            }
            return exitCode;
        }

        private static byte[] Initialize(CommunicationNamedPipesCommand pipe)
        {
            byte[] configuration = pipe.Connect(10000);
            if (configuration == null)
                throw new IOException("Unable to receive command configuration.");
            // An empty payload is valid (it decodes to the command defaults); the
            // decoded ReconConfig carries the recon options for Execute.
            return configuration;
        }

        private static void Execute(CommunicationNamedPipesCommand pipe, byte[] configuration)
        {
            ReconConfig config = ReconConfig.Decode(configuration);
            if (!pipe.sendConf_ongoingResult())
                throw new IOException("Unable to configure ongoing command results.");
            System.Collections.Generic.List<LdapRecon.ReconFile> files =
                config.Operation == "sessions" ? SessionRecon.Run(config) : LdapRecon.Run(config);
            foreach (LdapRecon.ReconFile file in files)
            {
                byte[] result = file.Bytes ?? Encoding.UTF8.GetBytes(file.Json);
                for (int offset = 0; offset < result.Length; offset += ResultBlockSize)
                {
                    int length = Math.Min(ResultBlockSize, result.Length - offset);
                    byte[] block = new byte[length + 5];
                    block[0] = (byte)'A'; block[1] = (byte)'D';
                    block[2] = (byte)'F'; block[3] = (byte)'1';
                    block[4] = file.Id;
                    Buffer.BlockCopy(result, offset, block, 5, length);
                    if (!pipe.sendResult(block))
                        throw new IOException("Unable to send command result block.");
                }
            }
        }

        private static bool Complete(CommunicationNamedPipesCommand pipe, bool succeeded)
        {
            // Exactly one terminal attempt; never replay a failed/partial frame.
            return succeeded ? pipe.sendReturnSuccess() : pipe.sendReturnFailed();
        }

        private static void Cleanup(CommunicationNamedPipesCommand pipe)
        {
            // Stop and join any operation workers added to Execute before completion.
            // No invocation-owned work may survive return to the agent host.
            try { pipe.Dispose(); }
            catch (Exception) { }
        }
    }
}
