package ghidra.app.plugin.processors.sleigh;

import java.lang.reflect.Field;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.Msg;

/**
 * SLEIGH language for Renesas RX with big-endian data: identical to {@link SleighLanguage} except
 * that instruction bytes are fetched through {@link RxWordSwappedMemBuffer} (instruction byte A =
 * memory byte A ^ 3). Memory contents are never changed.
 * <p>
 * This class lives in Ghidra's {@code ghidra.app.plugin.processors.sleigh} package because the
 * {@link SleighLanguage} constructor is package-private. {@link #parse} mirrors
 * {@code SleighLanguage.parse}, which is identical in Ghidra 11.3.2 and 12.2 (prototype creation,
 * prototype cache, delay-slot check, context commits), but creates {@link RxWordSwappedInstructionPrototype}s; the two private
 * fields it needs are read by reflection. Prototypes rebuilt from the program database are parsed
 * from program memory (see {@link #savedPrototypeSource}), which also reads Ghidra internals.
 * Re-check this class when upgrading Ghidra.
 */
public class RxWordSwappedSleighLanguage extends SleighLanguage {

	private final ContextCache cache;
	private final ConcurrentHashMap<Integer, SleighInstructionPrototype> protoMap;

	@SuppressWarnings("unchecked")
	RxWordSwappedSleighLanguage(SleighLanguageDescription description) throws Exception {
		super(description); // this constructor exists in 11.3.2 and 12.2
		cache = (ContextCache) superField("contextcache");
		protoMap = (ConcurrentHashMap<Integer, SleighInstructionPrototype>) superField(
			"instructProtoMap");
	}

	private Object superField(String name) throws ReflectiveOperationException {
		Field f = SleighLanguage.class.getDeclaredField(name);
		f.setAccessible(true);
		return f.get(this);
	}

	@Override
	public InstructionPrototype parse(MemBuffer buf, ProcessorContext context, boolean inDelaySlot)
			throws InsufficientBytesException, UnknownInstructionException {
		try {
			MemBuffer view = RxWordSwappedMemBuffer.wrap(savedPrototypeSource(buf, context));
			SleighInstructionPrototype newProto =
				new RxWordSwappedInstructionPrototype(this, view, context, cache, inDelaySlot, null);
			SleighInstructionPrototype res = protoMap.computeIfAbsent(newProto.hashCode(), h -> {
				newProto.cacheInfo(view, context, true);
				return newProto;
			});
			if (inDelaySlot && res.hasDelaySlots()) {
				throw new NestedDelaySlotException();
			}
			res.getParserContext(view, context).applyCommits(context);
			return res;
		}
		catch (MemoryAccessException e) {
			throw new InsufficientBytesException(e.getMessage());
		}
	}

	private static final String PROTO_CONTEXT_CLASS =
		"ghidra.program.database.code.PrototypeManager$ProtoProcessorContext";

	/**
	 * Ghidra saves each instruction prototype in the program database as the stored bytes
	 * [A, A + length) of its first instruction, and rebuilds it when the program is reopened (or
	 * after undo/redo) by parsing those bytes alone: PrototypeManager.createPrototype passes a
	 * ByteMemBufferImpl without Memory and a PrototypeManager.ProtoProcessorContext. The
	 * word-swapped fetch reads instruction byte A + i at (A + i) ^ 3, which can lie outside that
	 * range, so the rebuilt prototype would be wrong or invalid. For that parse, read the program's
	 * memory at A instead: the saved bytes are a copy of it, and Ghidra does not allow memory under
	 * an instruction to change. The program is reached through the context's enclosing
	 * PrototypeManager (field {@code program}), Ghidra 11.3.2 / 12.2 internals.
	 */
	private static MemBuffer savedPrototypeSource(MemBuffer buf, ProcessorContext context) {
		if (buf.getMemory() != null || context == null ||
			!PROTO_CONTEXT_CLASS.equals(context.getClass().getName())) {
			return buf;
		}
		try {
			Field outer = context.getClass().getDeclaredField("this$0");
			outer.setAccessible(true);
			Object prototypeManager = outer.get(context);
			Field programField = prototypeManager.getClass().getDeclaredField("program");
			programField.setAccessible(true);
			Program program = (Program) programField.get(prototypeManager);
			if (program == null) {
				return buf;
			}
			return new MemoryBufferImpl(program.getMemory(), buf.getAddress());
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			Msg.error(RxWordSwappedSleighLanguage.class,
				"Cannot read program memory to restore an RX instruction prototype at " +
					buf.getAddress(),
				e);
			return buf;
		}
	}

	/**
	 * Language property naming {@link RxWordSwappedDisassembler}, which Ghidra's disassembler
	 * factory instantiates for this language (emulators included). Only the RX:BE languages report
	 * it; the processor spec shared with the little-endian languages is unchanged.
	 */
	private static final String DISASSEMBLER_KEY = GhidraLanguagePropertyKeys.CUSTOM_DISASSEMBLER_CLASS;
	private static final String DISASSEMBLER_CLASS = RxWordSwappedDisassembler.class.getName();

	@Override
	public String getProperty(String key) {
		return DISASSEMBLER_KEY.equals(key) ? DISASSEMBLER_CLASS : super.getProperty(key);
	}

	@Override
	public String getProperty(String key, String defaultString) {
		return DISASSEMBLER_KEY.equals(key) ? DISASSEMBLER_CLASS
				: super.getProperty(key, defaultString);
	}

	@Override
	public boolean hasProperty(String key) {
		return DISASSEMBLER_KEY.equals(key) || super.hasProperty(key);
	}

	@Override
	public Set<String> getPropertyKeys() {
		Set<String> keys = new HashSet<>(super.getPropertyKeys());
		keys.add(DISASSEMBLER_KEY);
		return Collections.unmodifiableSet(keys);
	}

	/**
	 * True for languages that need the word-swapped instruction fetch: processor RX with
	 * big-endian data and little-endian instructions.
	 */
	public static boolean needsWordSwappedFetch(LanguageDescription d) {
		return d != null && "RX".equals(d.getProcessor().toString()) &&
			d.getEndian() == Endian.BIG && d.getInstructionEndian() == Endian.LITTLE;
	}
}
