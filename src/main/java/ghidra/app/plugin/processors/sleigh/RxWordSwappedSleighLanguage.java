package ghidra.app.plugin.processors.sleigh;

import java.lang.reflect.Field;
import java.util.concurrent.ConcurrentHashMap;

import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.task.TaskMonitor;

/**
 * SLEIGH language for Renesas RX with big-endian data: identical to {@link SleighLanguage} except
 * that instruction bytes are fetched through {@link RxWordSwappedMemBuffer} (instruction byte A =
 * memory byte A ^ 3). Memory contents are never changed.
 * <p>
 * This class lives in Ghidra's {@code ghidra.app.plugin.processors.sleigh} package because the
 * {@link SleighLanguage} constructor is package-private. {@link #parse} mirrors
 * {@code SleighLanguage.parse} of Ghidra 12.2 (prototype creation, prototype cache, delay-slot
 * check, context commits) but creates {@link RxWordSwappedInstructionPrototype}s; the two private
 * fields it needs are read by reflection. Re-check this class when upgrading Ghidra.
 */
public class RxWordSwappedSleighLanguage extends SleighLanguage {

	private final ContextCache cache;
	private final ConcurrentHashMap<Integer, SleighInstructionPrototype> protoMap;

	@SuppressWarnings("unchecked")
	RxWordSwappedSleighLanguage(SleighLanguageDescription description, TaskMonitor monitor)
			throws Exception {
		super(description, monitor);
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
			MemBuffer view = RxWordSwappedMemBuffer.wrap(buf);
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

	/**
	 * True for languages that need the word-swapped instruction fetch: processor RX with
	 * big-endian data and little-endian instructions.
	 */
	public static boolean needsWordSwappedFetch(LanguageDescription d) {
		return d != null && "RX".equals(d.getProcessor().toString()) &&
			d.getEndian() == Endian.BIG && d.getInstructionEndian() == Endian.LITTLE;
	}
}
