package ghidra.app.plugin.processors.sleigh;

import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;

import ghidra.app.util.PseudoInstruction;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.task.TaskMonitor;

/**
 * Disassembler for the RX big-endian (RX:BE) languages, installed through the language property
 * {@code customDisassemblerClass} (see {@link RxWordSwappedSleighLanguage#getProperty}).
 * <p>
 * It behaves like Ghidra's {@link Disassembler}, with one addition for pseudo-disassembly without
 * a program, which is how Ghidra's emulators decode ({@code Emulate} and
 * {@code SleighInstructionDecoder}, used by {@code EmulatorHelper}, {@code PcodeEmulator} and the
 * Debugger). There, each {@link PseudoInstruction} keeps only a copy of its own bytes
 * [A, A + length) and has no memory to read more from. The RX:BE word-swapped fetch reads
 * instruction byte A + i at (A + i) ^ 3, which can lie outside that copy, so the instruction's
 * operands and p-code would be built from missing bytes. For every such instruction of a block,
 * this disassembler saves the stored bytes of the 32-bit words it spans, read from the same block
 * buffer at the same time as the instruction's own copy; {@link RxWordSwappedMemBuffer#wrap} then
 * reads the instruction from those saved bytes. The bytes are tied to the instruction object (weak
 * identity map), so they are freed with it and never mix up instructions or programs.
 */
public class RxWordSwappedDisassembler extends Disassembler {

	public RxWordSwappedDisassembler(Program program, TaskMonitor monitor,
			DisassemblerMessageListener listener) {
		super(program, monitor, listener);
	}

	public RxWordSwappedDisassembler(Language language, AddressFactory addrFactory,
			TaskMonitor monitor, DisassemblerMessageListener listener) {
		super(language, addrFactory, monitor, listener);
	}

	public RxWordSwappedDisassembler(Program program, boolean markBadInstructions,
			boolean markUnimplementedPcode, boolean restrictToExecuteMemory, TaskMonitor monitor,
			DisassemblerMessageListener listener) {
		super(program, markBadInstructions, markUnimplementedPcode, restrictToExecuteMemory,
			monitor, listener);
	}

	@Override
	public InstructionBlock pseudoDisassembleBlock(MemBuffer blockMemBuffer,
			RegisterValue defaultContextValue, int limit) {
		InstructionBlock block = super.pseudoDisassembleBlock(blockMemBuffer, defaultContextValue,
			limit);
		if (block != null) {
			for (Instruction instr : block) {
				if (instr instanceof PseudoInstruction pi && pi.getMemory() == null) {
					SAVED.put(pi, saveWords(blockMemBuffer, pi));
				}
			}
		}
		return block;
	}

	/** Stored bytes of the aligned 32-bit words that hold the instruction's bytes. */
	private static SavedWords saveWords(MemBuffer blockMemBuffer, PseudoInstruction pi) {
		long addr = pi.getAddress().getOffset();
		long first = addr & ~3L;
		long end = (addr + pi.getLength() + 3) & ~3L;
		long blockStart = blockMemBuffer.getAddress().getOffset();
		byte[] bytes = new byte[(int) (end - first)];
		boolean[] valid = new boolean[bytes.length];
		for (int i = 0; i < bytes.length; i++) {
			try {
				bytes[i] = blockMemBuffer.getByte((int) (first + i - blockStart));
				valid[i] = true;
			}
			catch (MemoryAccessException | RuntimeException e) {
				// unreadable byte: reads of it fail like any unreadable memory
			}
		}
		return new SavedWords(pi.getAddress(), (int) (addr - first), bytes, valid,
			blockMemBuffer.isBigEndian());
	}

	/**
	 * The buffer to decode {@code buf} from: the saved words if {@code buf} is a pseudo-instruction
	 * created by this disassembler without program memory, otherwise {@code buf} itself.
	 */
	static MemBuffer source(MemBuffer buf) {
		if (buf instanceof PseudoInstruction pi && pi.getMemory() == null) {
			SavedWords saved = SAVED.get(pi);
			if (saved != null) {
				return saved;
			}
		}
		return buf;
	}

	private static final WeakIdentityMap<PseudoInstruction, SavedWords> SAVED =
		new WeakIdentityMap<>();

	/**
	 * Read-only buffer at the instruction address over the saved words; offsets are relative to the
	 * instruction address and may be negative (the start of its first word).
	 */
	private static final class SavedWords implements MemBuffer {
		private final Address addr;
		private final int addrIndex;
		private final byte[] bytes;
		private final boolean[] valid;
		private final boolean bigEndian;

		SavedWords(Address addr, int addrIndex, byte[] bytes, boolean[] valid, boolean bigEndian) {
			this.addr = addr;
			this.addrIndex = addrIndex;
			this.bytes = bytes;
			this.valid = valid;
			this.bigEndian = bigEndian;
		}

		@Override
		public byte getByte(int offset) throws MemoryAccessException {
			int i = addrIndex + offset;
			if (i < 0 || i >= bytes.length || !valid[i]) {
				throw new MemoryAccessException("Byte not available at " + addr + " + " + offset);
			}
			return bytes[i];
		}

		@Override
		public int getBytes(byte[] b, int offset) {
			for (int i = 0; i < b.length; i++) {
				try {
					b[i] = getByte(offset + i);
				}
				catch (MemoryAccessException e) {
					return i;
				}
			}
			return b.length;
		}

		@Override
		public Address getAddress() {
			return addr;
		}

		@Override
		public Memory getMemory() {
			return null;
		}

		@Override
		public boolean isBigEndian() {
			return bigEndian;
		}

		@Override
		public boolean isInitializedMemory() {
			return true;
		}

		private long value(int offset, int size) throws MemoryAccessException {
			long v = 0;
			for (int k = 0; k < size; k++) {
				int i = bigEndian ? k : size - 1 - k;
				v = (v << 8) | (getByte(offset + i) & 0xff);
			}
			return v;
		}

		@Override
		public short getShort(int offset) throws MemoryAccessException {
			return (short) value(offset, 2);
		}

		@Override
		public int getInt(int offset) throws MemoryAccessException {
			return (int) value(offset, 4);
		}

		@Override
		public long getLong(int offset) throws MemoryAccessException {
			return value(offset, 8);
		}

		@Override
		public BigInteger getBigInteger(int offset, int size, boolean signed)
				throws MemoryAccessException {
			byte[] be = new byte[size];
			for (int k = 0; k < size; k++) {
				be[bigEndian ? k : size - 1 - k] = getByte(offset + k);
			}
			return signed ? new BigInteger(be) : new BigInteger(1, be);
		}
	}

	/** Minimal thread-safe map with weakly held keys compared by identity. */
	private static final class WeakIdentityMap<K, V> {
		private final Map<Key<K>, V> map = new HashMap<>();
		private final ReferenceQueue<K> queue = new ReferenceQueue<>();

		private static final class Key<K> extends WeakReference<K> {
			private final int hash;

			Key(K key, ReferenceQueue<K> queue) {
				super(key, queue);
				hash = System.identityHashCode(key);
			}

			@Override
			public int hashCode() {
				return hash;
			}

			@Override
			public boolean equals(Object o) {
				if (this == o) {
					return true;
				}
				Object k = get();
				return k != null && o instanceof Key<?> other && other.get() == k;
			}
		}

		synchronized void put(K key, V value) {
			purge();
			map.put(new Key<>(key, queue), value);
		}

		synchronized V get(K key) {
			return map.get(new Key<>(key, null));
		}

		private void purge() {
			for (Object k; (k = queue.poll()) != null;) {
				map.remove(k);
			}
		}
	}
}
