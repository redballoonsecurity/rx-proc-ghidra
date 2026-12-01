package rx.analysis;

import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Creates entry points for Renesas RX images without symbols (.mot / S-record, raw binaries):
 * <ul>
 * <li>the fixed vector table at 0xFFFFFF80..0xFFFFFFFF (exception vectors and the reset vector
 * at 0xFFFFFFFC),</li>
 * <li>the relocatable interrupt vector table (256 entries) whose address the reset code loads into
 * INTB, either directly ({@code MVTC #imm, INTB}) or through a register
 * ({@code MOV.L #imm, Rn ; ... ; MVTC Rn, INTB}).</li>
 * </ul>
 * Vector entries are read with the program's data endianness. Enabled by default for non-ELF
 * programs; ELF files already provide their entry point and symbols.
 */
public class RxVectorTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "RX Vector Tables";
	private static final long FIXED_VECTORS = 0xFFFFFF80L;
	private static final long RESET_VECTOR = 0xFFFFFFFCL;
	private static final int RELOCATABLE_ENTRIES = 256;

	public RxVectorTableAnalyzer() {
		super(NAME, "Creates functions for the Renesas RX fixed vector table (reset and exception " +
			"vectors) and the relocatable interrupt vector table loaded into INTB.",
			AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return "RX".equals(program.getLanguage().getProcessor().toString());
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		String format = program.getExecutableFormat();
		return format == null || !format.contains("ELF");
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Memory memory = program.getMemory();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		if (!memory.contains(space.getAddress(RESET_VECTOR))) {
			return false;
		}

		// 1. fixed vector table
		List<Address> targets = new ArrayList<>();
		for (long v = FIXED_VECTORS; v <= RESET_VECTOR; v += 4) {
			Address target = readVector(program, space.getAddress(v), v == RESET_VECTOR ? "Reset" : null, log);
			if (target != null) {
				targets.add(target);
			}
		}
		createFunctions(program, targets, monitor);

		// 2. relocatable vector table, from MVTC ..., INTB in the code disassembled so far
		Address intb = findIntb(program, monitor);
		if (intb != null) {
			List<Address> isrs = new ArrayList<>();
			for (int i = 0; i < RELOCATABLE_ENTRIES; i++) {
				Address entry = intb.add(4L * i);
				if (!memory.contains(entry)) {
					break;
				}
				Address target = readVector(program, entry, null, log);
				if (target != null && !isrs.contains(target)) {
					isrs.add(target);
				}
			}
			createFunctions(program, isrs, monitor);
			try {
				program.getSymbolTable().createLabel(intb, "RX_relocatable_vectors", SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				// label is cosmetic
			}
			Msg.info(this, "RX relocatable vector table at " + intb + ": " + isrs.size() + " handlers");
		}
		return true;
	}

	/** Reads a vector at {@code at}, defines it as a pointer and returns its target if it is code. */
	private Address readVector(Program program, Address at, String entryName, MessageLog log) {
		Memory memory = program.getMemory();
		try {
			long value = memory.getInt(at) & 0xFFFFFFFFL;
			if (value == 0 || value == 0xFFFFFFFFL) {
				return null;
			}
			Address target = at.getNewAddress(value);
			MemoryBlock block = memory.getBlock(target);
			if (block == null || !block.isInitialized()) {
				return null;
			}
			try {
				DataUtilities.createData(program, at, PointerDataType.dataType, 4,
					DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			}
			catch (CodeUnitInsertionException e) {
				// already defined differently: keep it
			}
			program.getSymbolTable().addExternalEntryPoint(target);
			if (entryName != null) {
				program.getSymbolTable().createLabel(target, entryName, SourceType.ANALYSIS);
			}
			return target;
		}
		catch (Exception e) {
			log.appendMsg(NAME, "Could not read vector at " + at + ": " + e.getMessage());
			return null;
		}
	}

	private void createFunctions(Program program, List<Address> targets, TaskMonitor monitor) {
		AddressSet starts = new AddressSet();
		targets.forEach(starts::add);
		new DisassembleCommand(starts, null, true).applyTo(program, monitor);
		for (Address t : targets) {
			if (program.getListing().getInstructionAt(t) != null &&
				program.getFunctionManager().getFunctionAt(t) == null) {
				new CreateFunctionCmd(t).applyTo(program, monitor);
			}
		}
	}

	/** The scalar in operand {@code op} (getScalar() returns null for SLEIGH subtable immediates). */
	private static Scalar scalarOperand(Instruction ins, int op) {
		for (Object o : ins.getOpObjects(op)) {
			if (o instanceof Scalar sc) {
				return sc;
			}
		}
		return null;
	}

	/** Finds the INTB value set by {@code MVTC #imm,INTB} or {@code MOV.L #imm,Rn ... MVTC Rn,INTB}. */
	private Address findIntb(Program program, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		for (Instruction ins : listing.getInstructions(true)) {
			monitor.checkCancelled();
			if (!ins.getMnemonicString().equalsIgnoreCase("MVTC") || ins.getNumOperands() != 2 ||
				!"INTB".equalsIgnoreCase(ins.getDefaultOperandRepresentation(1))) {
				continue;
			}
			Scalar s = scalarOperand(ins, 0);
			if (s == null && ins.getRegister(0) != null) {
				// look back a few instructions for MOV.L #imm, Rn
				String reg = ins.getRegister(0).getName();
				Instruction prev = ins.getPrevious();
				for (int i = 0; i < 4 && prev != null && s == null; i++, prev = prev.getPrevious()) {
					if (prev.getMnemonicString().toUpperCase().startsWith("MOV") &&
						prev.getNumOperands() == 2 && prev.getRegister(1) != null &&
						prev.getRegister(1).getName().equals(reg)) {
						s = scalarOperand(prev, 0);
						break;
					}
				}
			}
			if (s != null) {
				Address a = ins.getAddress().getNewAddress(s.getUnsignedValue());
				if (program.getMemory().contains(a)) {
					return a;
				}
			}
		}
		return null;
	}
}
