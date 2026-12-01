package rx.elf;

import ghidra.app.util.bin.format.elf.*;
import ghidra.app.util.bin.format.elf.extend.ElfExtension;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * ELF loading support for Renesas RX.
 * <p>
 * Big-endian (MDE = big endian, ELFDATA2MSB) executables are loaded unchanged: the GNU toolchain
 * stores their code sections in the memory image's byte order, where each little-endian
 * instruction word appears byte-reversed (instruction byte A at address A ^ 3). The RX:BE
 * languages fetch instructions through that mapping (see RxWordSwappedSleighLanguage), so program
 * memory stays identical to the file and to the flashed .mot image.
 * <p>
 * Big-endian builds place .text, the relocatable vector table and .rodata in one RWX segment, so
 * this extension gives each memory block the execute permission of its own section; otherwise
 * Ghidra treats symbols in the vector table (e.g. {@code etext}) as code and disassembles it.
 */
public class RX_ElfExtension extends ElfExtension {

	/** e_machine value for Renesas RX */
	public static final short EM_RX = 173;

	@Override
	public boolean canHandle(ElfHeader elf) {
		return elf.e_machine() == EM_RX;
	}

	@Override
	public boolean canHandle(ElfLoadHelper elfLoadHelper) {
		Language language = elfLoadHelper.getProgram().getLanguage();
		return canHandle(elfLoadHelper.getElfHeader()) &&
			"RX".equals(language.getProcessor().toString());
	}

	@Override
	public String getDataTypeSuffix() {
		return "_RX";
	}

	@Override
	public void processElf(ElfLoadHelper elfLoadHelper, TaskMonitor monitor)
			throws CancelledException {
		ElfHeader elf = elfLoadHelper.getElfHeader();
		if (!elf.isBigEndian()) {
			return;
		}
		Memory memory = elfLoadHelper.getProgram().getMemory();
		for (ElfSectionHeader s : elf.getSections()) {
			monitor.checkCancelled();
			if (!s.isAlloc() || s.getSize() == 0) {
				continue;
			}
			Address a = elfLoadHelper.getDefaultAddress(s.getAddress());
			MemoryBlock b = memory.getBlock(a);
			// only adjust blocks that correspond exactly to this section
			if (b != null && b.getStart().equals(a) && b.getSize() == s.getSize() &&
				b.isExecute() != s.isExecutable()) {
				b.setExecute(s.isExecutable());
			}
		}
	}
}
