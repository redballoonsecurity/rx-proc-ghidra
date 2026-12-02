package ghidra.app.plugin.processors.sleigh;

import java.lang.reflect.Field;
import java.util.*;

import ghidra.framework.ModuleInitializer;
// Wildcard on purpose: SleighLanguageDescription is in ghidra.program.model.lang in Ghidra 11.3.2
// and in this package in 12.2 (same-package classes take precedence over wildcard imports).
import ghidra.program.model.lang.*;
import ghidra.util.Msg;

/**
 * Runs once at Ghidra startup (ModuleInitializer extension point, GUI and headless).
 * <p>
 * Ghidra's SLEIGH language provider always instantiates plain {@link SleighLanguage}s and offers no
 * hook for a custom language class. For every RX language with big-endian data and little-endian
 * instructions (the {@code RX:BE} languages) this pre-loads an {@link RxWordSwappedSleighLanguage}
 * into the provider's private language table, so the provider hands out that instance.
 * <p>
 * Depends on Ghidra internals, whose layout differs between the supported versions:
 * <ul>
 * <li>Ghidra 12.2: {@code SleighLanguageProvider.languages} maps each language ID to a private
 * {@code LanguageRec} with {@code langDesc} and {@code lang} fields.</li>
 * <li>Ghidra 11.3.2: {@code SleighLanguageProvider.descriptions} and {@code languages} map each
 * language ID to its description and to its loaded language.</li>
 * </ul>
 * The layout is detected at runtime. If neither matches, an error is shown and the RX big-endian
 * languages would decode incorrectly; RxBigEndianFetchCheckAnalyzer also reports that on every
 * affected program.
 */
public class RxBigEndianLanguageInitializer implements ModuleInitializer {

	@Override
	public String getName() {
		return "Renesas RX big-endian data (word-swapped instruction fetch)";
	}

	@Override
	public void run() {
		try {
			SleighLanguageProvider provider = SleighLanguageProvider.getSleighLanguageProvider();
			List<String> installed;
			String layout;
			synchronized (provider) {
				if (hasField(provider, "descriptions")) {
					layout = "Ghidra 11.3 layout";
					installed = installSeparateMaps(provider);
				}
				else {
					layout = "Ghidra 12 layout";
					installed = installLanguageRecs(provider);
				}
			}
			if (!installed.isEmpty()) {
				Msg.info(this,
					"RX word-swapped instruction fetch enabled for " + installed + " (" + layout + ")");
			}
		}
		catch (Exception e) {
			Msg.showError(this, null, "Renesas RX extension",
				"Could not install the RX big-endian (word-swapped instruction fetch) languages. " +
					"RX:BE programs will not disassemble correctly with this Ghidra version.",
				e);
		}
	}

	/** Ghidra 12.2: Map&lt;LanguageID, LanguageRec&gt; languages; LanguageRec.langDesc / lang. */
	private static List<String> installLanguageRecs(SleighLanguageProvider provider)
			throws Exception {
		List<String> installed = new ArrayList<>();
		Map<?, ?> languages = field(provider, "languages");
		for (Map.Entry<?, ?> e : languages.entrySet()) {
			Object rec = e.getValue();
			SleighLanguageDescription d = field(rec, "langDesc");
			if (!RxWordSwappedSleighLanguage.needsWordSwappedFetch(d) ||
				field(rec, "lang") instanceof RxWordSwappedSleighLanguage) {
				continue;
			}
			setField(rec, "lang", new RxWordSwappedSleighLanguage(d));
			installed.add(String.valueOf(e.getKey()));
		}
		return installed;
	}

	/**
	 * Ghidra 11.3.2: Map&lt;LanguageID, SleighLanguageDescription&gt; descriptions and
	 * Map&lt;LanguageID, SleighLanguage&gt; languages.
	 */
	@SuppressWarnings({ "unchecked", "rawtypes" })
	private static List<String> installSeparateMaps(SleighLanguageProvider provider)
			throws Exception {
		List<String> installed = new ArrayList<>();
		Map<?, ?> descriptions = field(provider, "descriptions");
		Map languages = field(provider, "languages");
		for (Map.Entry<?, ?> e : descriptions.entrySet()) {
			SleighLanguageDescription d = (SleighLanguageDescription) e.getValue();
			if (!RxWordSwappedSleighLanguage.needsWordSwappedFetch(d) ||
				languages.get(e.getKey()) instanceof RxWordSwappedSleighLanguage) {
				continue;
			}
			languages.put(e.getKey(), new RxWordSwappedSleighLanguage(d));
			installed.add(String.valueOf(e.getKey()));
		}
		return installed;
	}

	private static boolean hasField(Object obj, String name) {
		try {
			obj.getClass().getDeclaredField(name);
			return true;
		}
		catch (NoSuchFieldException e) {
			return false;
		}
	}

	@SuppressWarnings("unchecked")
	private static <T> T field(Object obj, String name) throws ReflectiveOperationException {
		Field f = obj.getClass().getDeclaredField(name);
		f.setAccessible(true);
		return (T) f.get(obj);
	}

	private static void setField(Object obj, String name, Object value)
			throws ReflectiveOperationException {
		Field f = obj.getClass().getDeclaredField(name);
		f.setAccessible(true);
		f.set(obj, value);
	}
}
