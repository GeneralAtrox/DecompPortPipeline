"""The script that keeps a headless Ghidra answering decompile requests from its standard input."""
from __future__ import annotations

SERVER = """\
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Base64;

public class DpServe extends GhidraScript {
  public void run() throws Exception {
    DecompInterface decompiler = new DecompInterface();
    decompiler.openProgram(currentProgram);
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
    reply("READY", currentProgram.getName());
    String line;
    while ((line = in.readLine()) != null && !line.equals("quit")) {
      try {
        Address at = toAddr(Long.decode(line.trim()));
        Function function = getFunctionAt(at);
        if (function == null) {
          new DisassembleCommand(at, null, true).applyTo(currentProgram, monitor);
          new CreateFunctionCmd(at).applyTo(currentProgram, monitor);
          function = getFunctionAt(at);
        }
        if (function == null) { reply("ERR", "no function at " + line); continue; }
        DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
        if (result.getDecompiledFunction() == null) reply("ERR", result.getErrorMessage());
        else reply("OK", result.getDecompiledFunction().getC());
      } catch (Exception error) {
        reply("ERR", error.toString());
      }
    }
    decompiler.dispose();
  }

  private void reply(String status, String text) throws Exception {
    String body = Base64.getEncoder().encodeToString(text.getBytes("UTF-8"));
    System.out.println("DPSERVE " + status + " " + body);
    System.out.flush();
  }
}
"""
