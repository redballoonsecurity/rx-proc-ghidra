// Headless end-to-end checks of the RX:BE languages (big-endian data, word-swapped instruction fetch).
// Each case builds a synthetic big-endian image in code: code words byte-reversed (instruction byte A
// stored at A ^ 3), as a big-endian RX holds them, and data big-endian. Images are loaded as stored with
// Ghidra's BinaryLoader.
//   be_decode_save_reopen          both RX:BE variants: the stored code decodes (instructions spanning
//                                  word boundaries included), memory equals the file, and the listing
//                                  and p-code are the same after saving and reopening the program
//   be_auto_analysis_emulation     auto-analysis with the RX analyzers finds the reset and interrupt
//                                  handlers, and EmulatorHelper and PcodeEmulator run the reset code
// Results are printed as "RXTEST PASS|FAIL be-e2e:<case> ..." and "RXTEST SUMMARY be pass= fail=".
// Usage: -postScript RxBigEndianTest.java (the current program is only the host)
//@category Test
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.plugin.processors.sleigh.RxWordSwappedSleighLanguage;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class RxBigEndianTest extends GhidraScript {

    private static final String[] BE_LANGS = { "RX:BE:32:RXv2", "RX:BE:32:RXv3" };
    private int pass, fail;

    private interface Case {
        String run() throws Exception;
    }

    @Override
    public void run() throws Exception {
        caseRun("be_decode_save_reopen", this::decodeSaveReopen);
        caseRun("be_auto_analysis_emulation", this::autoAnalysisEmulation);
        println("RXTEST SUMMARY be pass=" + pass + " fail=" + fail);
    }

    // ---- be_decode_save_reopen ----

    private static final long STUB_BASE = 0xFFF80000L;
    /** In fetch order: MOV.L #0xFFD00000,R1 (spans words 0-1); MVTC R1,INTB (spans words 1-2); NOP; NOP; RTS. */
    private static final byte[] STUB = bytes(0xFB, 0x12, 0x00, 0x00, 0xD0, 0xFF, 0xFD, 0x68, 0x1C, 0x03, 0x03, 0x02);
    private static final List<String> STUB_LISTING =
        List.of("MOV.L #0xffd00000,R1", "MVTC R1,INTB", "NOP", "NOP", "RTS");

    private String decodeSaveReopen() throws Exception {
        byte[] img = Arrays.copyOf(swapWords(STUB), 0x100);
        for (String lang : BE_LANGS) {
            String err = decodeSaveReopen(lang, img);
            if (err != null) return lang + ": " + err;
        }
        return null;
    }

    private String decodeSaveReopen(String lang, byte[] img) throws Exception {
        DomainFolder root = state.getProject().getProjectData().getRootFolder();
        String name = "be_reopen_" + lang.replace(':', '_');
        DomainFile file;
        List<String> before;
        try (LoadResults<Program> results = load(name, img, lang, STUB_BASE)) {
            Program p = results.getPrimaryDomainObject(this);
            try {
                if (!(p.getLanguage() instanceof RxWordSwappedSleighLanguage))
                    return "language class " + p.getLanguage().getClass().getName() + " (word-swapped fetch not installed)";
                int tx = p.startTransaction("disassemble");
                try {
                    new DisassembleCommand(addr(p, STUB_BASE), null, true).applyTo(p, monitor);
                }
                finally {
                    p.endTransaction(tx, true);
                }
                List<String> got = new ArrayList<>();
                for (Instruction i : p.getListing().getInstructions(true)) got.add(i.toString());
                if (!got.equals(STUB_LISTING)) return "listing " + got + " want " + STUB_LISTING;
                byte[] mem = new byte[img.length];
                p.getMemory().getBytes(addr(p, STUB_BASE), mem);
                if (!Arrays.equals(mem, img)) return "memory differs from the file";
                before = dump(p);
                file = root.createFile(name, p, monitor);
            }
            finally {
                p.release(this);
            }
        }
        // reopening rebuilds the instruction prototypes from the program database
        Program q = (Program) file.getDomainObject(this, false, false, monitor);
        try {
            List<String> after = dump(q);
            if (!after.equals(before)) return "after reopening: " + after + " want " + before;
            return null;
        }
        finally {
            q.release(this);
            file.delete();
        }
    }

    /** Each instruction as "address text | p-code ops". */
    private static List<String> dump(Program p) {
        List<String> out = new ArrayList<>();
        for (Instruction i : p.getListing().getInstructions(true)) {
            StringBuilder sb = new StringBuilder(i.getAddress() + " " + i);
            for (PcodeOp op : i.getPcode()) sb.append(" | ").append(op);
            out.add(sb.toString());
        }
        return out;
    }

    // ---- be_auto_analysis_emulation ----

    private static final long BASE = 0xFFFFF000L, INTB = BASE + 0x400, HANDLER = BASE + 0x800;

    /**
     * 4 KiB at the top of memory: reset code at the base (MOV.L #INTB,R1; MVTC R1,INTB; RTS), the
     * relocatable vector table at +0x400 (256 pointers to an RTE at +0x800), the fixed vector table at
     * 0xFFFFFF80 pointing to the same handler, and the reset vector pointing to the base.
     */
    private static byte[] vectorImage() {
        byte[] img = new byte[0x1000];
        byte[] reset = bytes(0xFB, 0x12, (int) INTB & 0xFF, (int) (INTB >> 8) & 0xFF, (int) (INTB >> 16) & 0xFF,
            (int) (INTB >>> 24) & 0xFF, 0xFD, 0x68, 0x1C, 0x02, 0x03, 0x03);
        System.arraycopy(swapWords(reset), 0, img, 0, reset.length);
        System.arraycopy(swapWords(bytes(0x7F, 0x95, 0x03, 0x03)), 0, img, 0x800, 4); // RTE; NOP; NOP
        for (int i = 0; i < 256; i++) System.arraycopy(be32(HANDLER), 0, img, 0x400 + 4 * i, 4);
        for (int o = 0xF80; o < 0xFFC; o += 4) System.arraycopy(be32(HANDLER), 0, img, o, 4);
        System.arraycopy(be32(BASE), 0, img, 0xFFC, 4);
        return img;
    }

    private String autoAnalysisEmulation() throws Exception {
        try (LoadResults<Program> results = load("be_auto_analysis", vectorImage(), BE_LANGS[1], BASE)) {
            Program p = results.getPrimaryDomainObject(this);
            try {
                autoAnalyze(p);
                String err = checkFunction(p, BASE, "MOV.L");
                if (err == null) err = checkFunction(p, HANDLER, "RTE");
                if (err == null && p.getSymbolTable().getGlobalSymbol("RX_relocatable_vectors", addr(p, INTB)) == null)
                    err = "no RX_relocatable_vectors label at INTB";
                if (err == null) err = checkPointer(p, INTB, HANDLER);
                if (err == null) err = checkPointer(p, 0xFFFFFFFCL, BASE);
                int bad = p.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR);
                if (err == null && bad != 0) err = bad + " error bookmarks";
                if (err == null) err = emulateHelper(p);
                if (err == null) err = emulatePcode(p);
                return err;
            }
            finally {
                p.release(this);
            }
        }
    }

    /** EmulatorHelper (Emulate / SleighInstructionDecoder) over the reset code. */
    private String emulateHelper(Program p) throws Exception {
        EmulatorHelper eh = new EmulatorHelper(p);
        try {
            eh.writeRegister("PC", BASE);
            for (int i = 0; i < 2; i++)
                if (!eh.step(monitor)) return "EmulatorHelper step " + i + ": " + eh.getLastError();
            long intb = eh.readRegister("INTB").longValue(), pc = eh.readRegister("PC").longValue();
            return intb == INTB && pc == BASE + 9 ? null
                : String.format("EmulatorHelper INTB=0x%x PC=0x%x (want 0x%x, 0x%x)", intb, pc, INTB, BASE + 9);
        }
        finally {
            eh.dispose();
        }
    }

    /** PcodeEmulator (as the Debugger uses) with the program's memory copied in, over the reset code. */
    private String emulatePcode(Program p) throws Exception {
        PcodeEmulator emu = new PcodeEmulator(p.getLanguage());
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isInitialized()) continue;
            byte[] bytes = new byte[(int) b.getSize()];
            b.getBytes(b.getStart(), bytes);
            emu.getSharedState().setVar(b.getStart(), bytes.length, false, bytes);
        }
        PcodeThread<byte[]> th = emu.newThread();
        th.overrideCounter(addr(p, BASE));
        th.overrideContextWithDefault();
        for (int i = 0; i < 2; i++) th.stepInstruction();
        // the RX:BE register file is big-endian, so the value's bytes are most significant first
        long intb = new BigInteger(1, th.getState().getVar(p.getLanguage().getRegister("INTB"), Reason.INSPECT)).longValue();
        long pc = th.getCounter().getOffset();
        return intb == INTB && pc == BASE + 9 ? null
            : String.format("PcodeEmulator INTB=0x%x PC=0x%x (want 0x%x, 0x%x)", intb, pc, INTB, BASE + 9);
    }

    private void autoAnalyze(Program p) {
        int tx = p.startTransaction("analyze");
        try {
            ghidra.app.plugin.core.analysis.AutoAnalysisManager mgr =
                ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(p);
            mgr.initializeOptions();
            mgr.reAnalyzeAll(null);
            mgr.startAnalysis(monitor);
        }
        finally {
            p.endTransaction(tx, true);
        }
    }

    // ---- helpers ----

    private void caseRun(String name, Case c) {
        String err;
        try {
            err = c.run();
        }
        catch (Throwable t) {
            err = "exception: " + t;
        }
        if (err == null) pass++;
        else fail++;
        println("RXTEST " + (err == null ? "PASS" : "FAIL") + " be-e2e:" + name + (err == null ? "" : " " + err));
    }

    private LoadResults<Program> load(String name, byte[] img, String lang, long base) throws Exception {
        return ProgramLoader.builder()
                .source(img)
                .name(name)
                .loaders(BinaryLoader.class)
                .language(lang)
                .compiler("default")
                .addLoaderArg("-loader-baseAddr", String.format("0x%08X", base))
                .log(new MessageLog())
                .monitor(monitor)
                .load();
    }

    private static String checkFunction(Program p, long at, String mnemonic) {
        Function f = p.getFunctionManager().getFunctionAt(addr(p, at));
        if (f == null) return String.format("no function at 0x%08X", at);
        Instruction i = p.getListing().getInstructionAt(addr(p, at));
        String got = i == null ? "none" : i.getMnemonicString();
        return got.equals(mnemonic) ? null : String.format("first instruction at 0x%08X is %s, want %s", at, got, mnemonic);
    }

    /** A pointer to {@code target} at {@code at}, on its own or as the first element of a pointer array. */
    private static String checkPointer(Program p, long at, long target) {
        Data d = p.getListing().getDefinedDataAt(addr(p, at));
        if (d != null && d.isArray() && d.getNumComponents() > 0) d = d.getComponent(0);
        if (d == null || !(d.getDataType() instanceof Pointer))
            return String.format("no pointer at 0x%08X (%s)", at, d == null ? "undefined" : d.getDataType().getName());
        Object v = d.getValue();
        return v instanceof Address a && a.getOffset() == target ? null
            : String.format("pointer at 0x%08X is %s, want 0x%08X", at, v, target);
    }

    private static Address addr(Program p, long off) {
        return p.getAddressFactory().getDefaultAddressSpace().getAddress(off);
    }

    /** Byte-reverses each 32-bit word (the length must be a multiple of 4). */
    private static byte[] swapWords(byte[] b) {
        if (b.length % 4 != 0) throw new IllegalArgumentException("length " + b.length + " is not a multiple of 4");
        byte[] out = new byte[b.length];
        for (int i = 0; i < b.length; i++) out[i] = b[(i & ~3) + 3 - (i & 3)];
        return out;
    }

    private static byte[] bytes(int... v) {
        byte[] b = new byte[v.length];
        for (int i = 0; i < v.length; i++) b[i] = (byte) v[i];
        return b;
    }

    private static byte[] be32(long v) {
        return new byte[] { (byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v };
    }
}
