package ghidra.app.plugin.processors.sleigh;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * SLEIGH instruction prototype for RX with big-endian data. Ghidra re-parses an instruction (for
 * operands, references and p-code) from the program memory it hands to the prototype; every such
 * re-parse reads the instruction bytes through {@link RxWordSwappedMemBuffer}.
 */
public class RxWordSwappedInstructionPrototype extends SleighInstructionPrototype {

	public RxWordSwappedInstructionPrototype(SleighLanguage language, MemBuffer buf,
			ProcessorContextView context, ContextCache cache, boolean inDelaySlot,
			SleighDebugLogger debug) throws UnknownInstructionException, MemoryAccessException {
		super(language, RxWordSwappedMemBuffer.wrap(buf), context, cache, inDelaySlot, debug);
	}

	@Override
	public SleighParserContext getParserContext(MemBuffer buf, ProcessorContextView context)
			throws MemoryAccessException {
		return super.getParserContext(RxWordSwappedMemBuffer.wrap(buf), context);
	}

	@Override
	public ParserContext getPseudoParserContext(Address addr, MemBuffer buffer,
			ProcessorContextView processorContext) throws InsufficientBytesException,
			UnknownInstructionException, UnknownContextException, MemoryAccessException {
		return super.getPseudoParserContext(addr, RxWordSwappedMemBuffer.wrap(buffer),
			processorContext);
	}
}
