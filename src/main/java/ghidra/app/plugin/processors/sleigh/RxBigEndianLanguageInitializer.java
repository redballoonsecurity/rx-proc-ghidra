package ghidra.app.plugin.processors.sleigh;

import java.lang.reflect.Field;
import java.util.*;

import ghidra.framework.ModuleInitializer;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Runs once at Ghidra startup (ModuleInitializer extension point, GUI and headless).
 * <p>
 * Ghidra's SLEIGH language provider always instantiates plain {@link SleighLanguage}s and offers no
 * hook for a custom language class. For every RX language with big-endian data and little-endian
 * instructions (the {@code RX:BE} languages) this pre-loads an {@link RxWordSwappedSleighLanguage}
 * into the provider's (private) language record, so the provider hands out that instance.
 * <p>
 * Depends on Ghidra 12.2 internals: {@code SleighLanguageProvider.languages} and the {@code lang} /
 * {@code langDesc} fields of its private {@code LanguageRec} class. If they change, an error is
 * shown and the RX big-endian languages would decode incorrectly; RxBigEndianFetchCheckAnalyzer
 * also reports that on every affected program.
 */
public class RxBigEndianLanguageInitializer implements ModuleInitializer {

	@Override
	public String getName() {
		return "Renesas RX big-endian data (word-swapped instruction fetch)";
	}

	@Override
	public void run() {
		List<String> installed = new ArrayList<>();
		try {
			SleighLanguageProvider provider = SleighLanguageProvider.getSleighLanguageProvider();
			Field languagesField = SleighLanguageProvider.class.getDeclaredField("languages");
			languagesField.setAccessible(true);
			Map<?, ?> languages = (Map<?, ?>) languagesField.get(provider);
			synchronized (provider) {
				for (Map.Entry<?, ?> e : languages.entrySet()) {
					Object rec = e.getValue();
					Field descField = rec.getClass().getDeclaredField("langDesc");
					Field langField = rec.getClass().getDeclaredField("lang");
					descField.setAccessible(true);
					langField.setAccessible(true);
					SleighLanguageDescription d = (SleighLanguageDescription) descField.get(rec);
					if (!RxWordSwappedSleighLanguage.needsWordSwappedFetch(d) ||
						langField.get(rec) instanceof RxWordSwappedSleighLanguage) {
						continue;
					}
					langField.set(rec, new RxWordSwappedSleighLanguage(d, TaskMonitor.DUMMY));
					installed.add(String.valueOf(e.getKey()));
				}
			}
			if (!installed.isEmpty()) {
				Msg.info(this, "RX word-swapped instruction fetch enabled for " + installed);
			}
		}
		catch (Exception e) {
			Msg.showError(this, null, "Renesas RX extension",
				"Could not install the RX big-endian (word-swapped instruction fetch) languages. " +
					"RX:BE programs will not disassemble correctly with this Ghidra version.",
				e);
		}
	}
}
