package rx.analysis;

import ghidra.app.plugin.processors.sleigh.RxWordSwappedSleighLanguage;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Safety check for the Renesas RX big-endian (RX:BE) languages: they only disassemble correctly
 * when the word-swapped instruction fetch is active (installed at startup by
 * RxBigEndianLanguageInitializer, which relies on Ghidra internals). If it is not, this reports an
 * error before any code is disassembled instead of letting Ghidra produce wrong instructions.
 */
public class RxBigEndianFetchCheckAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "RX Big-Endian Fetch Check";

	public RxBigEndianFetchCheckAnalyzer() {
		super(NAME, "Checks that the Renesas RX big-endian language uses the word-swapped " +
			"instruction fetch; RX:BE programs disassemble incorrectly without it.",
			AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.before());
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return RxWordSwappedSleighLanguage.needsWordSwappedFetch(
			program.getLanguage().getLanguageDescription());
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		return true;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) {
		if (program.getLanguage() instanceof RxWordSwappedSleighLanguage) {
			return true;
		}
		String msg = "Language " + program.getLanguageID() + " is not using the RX word-swapped " +
			"instruction fetch (" + program.getLanguage().getClass().getName() + "). " +
			"Instructions will be decoded incorrectly. Check the Ghidra log for an error from " +
			"RxBigEndianLanguageInitializer (unsupported Ghidra version?).";
		log.appendMsg(NAME, msg);
		program.getBookmarkManager()
				.setBookmark(program.getMinAddress(), BookmarkType.ERROR, NAME, msg);
		Msg.showError(this, null, NAME, msg);
		return false;
	}
}
