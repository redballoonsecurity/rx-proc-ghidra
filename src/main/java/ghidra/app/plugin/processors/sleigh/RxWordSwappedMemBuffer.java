package ghidra.app.plugin.processors.sleigh;

import java.math.BigInteger;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.*;

/**
 * Read-only instruction-fetch view for Renesas RX with big-endian data (MDE = big endian).
 * <p>
 * RX instructions are little-endian: the CPU fetches an aligned 32-bit word and consumes its bytes
 * from the least significant one up. With big-endian data, byte address A of a word is its most
 * significant byte, so in the memory image (as flashed, as stored in the ELF file and as shown by
 * debuggers) the instruction byte at address A is the byte stored at address A ^ 3.
 * <p>
 * This view returns the instruction stream in decode order without modifying memory. Multi-byte
 * reads are little-endian (instruction byte order).
 */
public class RxWordSwappedMemBuffer implements MemBuffer {

	private final MemBuffer base;
	private final Address addr;
	private final Memory memory;

	private RxWordSwappedMemBuffer(MemBuffer base) {
		this.base = base;
		this.addr = base.getAddress();
		this.memory = base.getMemory();
	}

	/**
	 * Wraps {@code buf}, unless it already is a swapped view (A ^ 3 is its own inverse). A
	 * pseudo-instruction decoded without program memory (emulators) is read from the words that
	 * {@link RxWordSwappedDisassembler} saved for it, since its own copy only covers
	 * [A, A + length).
	 */
	public static MemBuffer wrap(MemBuffer buf) {
		return buf instanceof RxWordSwappedMemBuffer ? buf
				: new RxWordSwappedMemBuffer(RxWordSwappedDisassembler.source(buf));
	}

	@Override
	public byte getByte(int offset) throws MemoryAccessException {
		long logical = addr.getOffset() + offset;
		// Reads past either end of the address space (e.g. an instruction fetch running past
		// 0xFFFFFFFF, where the RX fixed vector table ends) must fail like any unreadable byte.
		// Within the space, A ^ 3 stays in the same aligned word and is therefore valid too.
		if (offset < 0 && Long.compareUnsigned(logical, addr.getOffset()) > 0 ||
			offset >= 0 && Long.compareUnsigned(logical, addr.getOffset()) < 0 ||
			Long.compareUnsigned(logical, addr.getAddressSpace().getMaxAddress().getOffset()) > 0) {
			throw new MemoryAccessException(
				"Instruction byte outside the address space: " + addr + " + " + offset);
		}
		long physical = logical ^ 3;
		if (memory != null) {
			// absolute read: the byte may lie before the instruction address or in another block
			return memory.getByte(addr.getNewAddress(physical));
		}
		return base.getByte((int) (physical - addr.getOffset()));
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
		return memory;
	}

	@Override
	public boolean isBigEndian() {
		return false;
	}

	@Override
	public boolean isInitializedMemory() {
		return base.isInitializedMemory();
	}

	private long littleEndian(int offset, int size) throws MemoryAccessException {
		long v = 0;
		for (int i = size - 1; i >= 0; i--) {
			v = (v << 8) | (getByte(offset + i) & 0xff);
		}
		return v;
	}

	@Override
	public short getShort(int offset) throws MemoryAccessException {
		return (short) littleEndian(offset, 2);
	}

	@Override
	public int getInt(int offset) throws MemoryAccessException {
		return (int) littleEndian(offset, 4);
	}

	@Override
	public long getLong(int offset) throws MemoryAccessException {
		return littleEndian(offset, 8);
	}

	@Override
	public BigInteger getBigInteger(int offset, int size, boolean signed)
			throws MemoryAccessException {
		byte[] be = new byte[size];
		for (int i = 0; i < size; i++) {
			be[size - 1 - i] = getByte(offset + i);
		}
		return signed ? new BigInteger(be) : new BigInteger(1, be);
	}
}
