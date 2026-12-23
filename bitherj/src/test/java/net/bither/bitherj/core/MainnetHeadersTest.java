package net.bither.bitherj.core;

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.db.imp.AbstractBlockProvider;
import net.bither.bitherj.db.imp.base.IDb;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.utils.Utils;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

public class MainnetHeadersTest {
    private static final int INTERVAL = BitherjSettings.BLOCK_DIFFICULTY_INTERVAL;
    // Public mainnet headers at two consecutive difficulty boundaries and after the first.
    private static final int NEXT_PERIOD = 979776;
    private static final String PERIOD_START =
            "0040bf31bfddb3ed4ce890a6cd46f25dfc6c8b324096898e894c01000000000000000000"
            + "a65c6dc9d964e093e833374e7905849eef42f34000bc039f960f9e2d8c4d5edc6012096ba3f00117c42a2697";
    static final String FIRST =
            "00e0612bcc45f3139f1d66c4581387c98d8e7f218b9eb49e184101000000000000000000"
            + "1e43326b22ada439afa59d595f75c5e76a1043fb4c3a9f581b23e740f4fca35f4a16096ba3f00117dc1d2d22";
    // Produced by the old 100-byte writer for PERIOD_START followed by FIRST.
    static final String LEGACY_RECORD =
            "000EEB611F88F4B7D44CDA00AEE0636D4CC52E5FA40D3BCD90A300000000000000000000"
            + "0000000000000000000000000000000000000000000083F5AA9F279172C836FA"
            + "7C83C502F2AB1410BC9AD7ECE5A3C29179B7EF202EA5CB5EB4CF017E55466947";
    private static final String SECOND =
            "00e016281f88f4b7d44cda00aee0636d4cc52e5fa40d3bcd90a300000000000000000000"
            + "1d94b6699456192d35c49b0838b3d37b257f1e13f0ae4b283c5b54396e605c2f3d17096ba3f001172b2c468a";
    private static final String RETARGET =
            "00e0a628f35c793db65a724843b054e894fe3aca2b233df807b901000000000000000000"
            + "07c800182295e6278f4f7478317b213d1b542c2dde120eafe214855d495c94add8f41c6b09170217400abc28";

    static Block periodStart() {
        Block block = new Block(Utils.hexStringToByteArray(PERIOD_START));
        block.setBlockNo(NEXT_PERIOD - INTERVAL);
        return block;
    }

    private static final MainnetHeaders.PeriodSource NO_DOWNLOAD = (height, hash) -> {
        throw new AssertionError("Unexpected SPV request at " + height);
    };

    // Use synthetic headers for long chains, keeping real hashes, linkage and difficulty checks.
    static class TestHeader extends Block {
        boolean checked;

        TestHeader(Block previous, int nonce) {
            setMain(true);
            setBlockPrev(previous.getBlockHash());
            setBlockRoot(new byte[32]);
            setBlockNonce(nonce);
            setBlockBits(previous.getBlockBits());
            // Make the first-to-last time span exactly one target period.
            int spacing = previous.getBlockNo() % INTERVAL == INTERVAL - 2 ? 2 : 1;
            setBlockTime(previous.getBlockTime() + spacing * BitherjSettings.TARGET_SPACING);
        }

        @Override public void verifyHeader() { checked = true; }
    }

    private static MainnetHeaders verifiedThrough(int index) {
        Block seed = periodStart();
        MainnetHeaders proof = new MainnetHeaders(seed);
        proof.append(seed);
        for (int i = 1; i <= index; i++) {
            TestHeader next = new TestHeader(proof.tip(), 0);
            proof.append(next);
            assertTrue(next.checked);
        }
        return proof;
    }

    @Test
    public void peersShareOnlyIdenticalCompletedPeriodsAfterIndependentVerification() {
        MainnetHeaders first = verifiedThrough(2 * INTERVAL);
        byte[] record = first.resumeRecord(first.tip());
        assertNotNull(record);
        for (int p = 1; p < BitherjSettings.MaxPeerConnections; p++) {
            MainnetHeaders peer = verifiedThrough(2 * INTERVAL);
            assertSame(first.periodAt(0), peer.periodAt(0));
            assertSame(first.periodAt(INTERVAL), peer.periodAt(INTERVAL));
            assertNotSame(first.periodAt(2 * INTERVAL), peer.periodAt(2 * INTERVAL));
            assertEquals(0, first.compareWork(peer));
            assertArrayEquals(record, peer.resumeRecord(peer.tip()));
        }
        byte[] locator = first.locators().get(0);
        locator[31] ^= 1;
        assertFalse(first.matches(locator, first.tip().getBlockNo() - 1));
        assertTrue(first.matches(first.tip().getBlockPrev(), first.tip().getBlockNo() - 1));
    }

    @Test
    public void prefixAtPeriodBoundaryStillChecksRetargetAndPreservesWork() {
        MainnetHeaders original = verifiedThrough(INTERVAL);
        List<byte[]> locators = original.locators();
        MainnetHeaders prefix = original.prefix(locators.get(0), locators);
        assertSame(original.periodAt(0), prefix.periodAt(0));
        Block wrong = new TestHeader(prefix.tip(), 0);
        wrong.setBlockBits(wrong.getBlockBits() + 1);
        try {
            prefix.append(wrong);
            org.junit.Assert.fail("Incorrect difficulty accepted after a shared period");
        } catch (VerificationException expected) {
            assertEquals(NEXT_PERIOD - 1, prefix.tip().getBlockNo());
        }
        prefix.append(new TestHeader(prefix.tip(), 0));
        assertEquals(0, prefix.compareWork(original));
        assertArrayEquals(original.tip().getBlockHash(), prefix.tip().getBlockHash());
    }

    @Test
    public void forkInsideSharedPeriodCannotOverwriteHistoryOrWinOnEqualWork() {
        MainnetHeaders original = verifiedThrough(2 * INTERVAL);
        List<byte[]> locators = original.locators();
        MainnetHeaders fork = original.prefix(locators.get(1), locators);
        Block parent = fork.tip();
        fork.append(new TestHeader(parent, 1));
        assertSame(original.periodAt(0), fork.periodAt(0));
        assertNotSame(original.periodAt(INTERVAL), fork.periodAt(INTERVAL));
        Block local = fork.tip();
        assertTrue(original.matches(locators.get(0), local.getBlockNo()));
        assertFalse(original.matches(local.getBlockHash(), local.getBlockNo()));
        AbstractBlockProvider db = new Wallet() {
            public Block getMainChainBlock(byte[] hash) {
                return Arrays.equals(hash, parent.getBlockHash()) ? parent : null;
            }
        };
        MainnetHeaders equal = original.prefix(locators.get(0), locators);
        assertEquals(-1, equal.syncStartHeight(local, db));
        assertEquals(parent.getBlockNo(), original.syncStartHeight(local, db));
    }

    @Test
    public void replayTheWalletPeriodWhenThereIsNoResumeRecord() throws Exception {
        Block seed = new Block(Utils.hexStringToByteArray(RETARGET));
        seed.setBlockNo(NEXT_PERIOD);
        seed.setMain(true);
        AbstractBlockProvider db = new AbstractBlockProvider() {
            public Block getLastBlock() { return seed; }
            public Block getMainChainBlockByHeight(int height) {
                return height == seed.getBlockNo() ? seed : null;
            }
            public List<Block> getBlocksFrom(int height) { return Arrays.asList(seed); }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        MainnetHeaders base = MainnetHeaders.fromWallet(db, NO_DOWNLOAD);
        assertNull(base.tip());
        assertArrayEquals(seed.getBlockPrev(), base.locators().get(0));
        MainnetHeaders proof = base.prefix(seed.getBlockPrev(), base.locators());
        proof.append(new Block(Utils.hexStringToByteArray(RETARGET)));
        assertEquals(NEXT_PERIOD, proof.tip().getBlockNo());
        MainnetHeaders restored = MainnetHeaders.restore(proof.resumeRecord(seed), db);
        assertEquals(0, restored.compareWork(proof));
        assertArrayEquals(seed.getBlockPrev(), restored.restart().locators().get(0));
    }

    @Test
    public void replayCurrentPeriodWhenOlderStoredHeaderIsCorrupt() throws Exception {
        Block previous = periodStart();
        Block current = new Block(Utils.hexStringToByteArray(RETARGET));
        current.setBlockNo(NEXT_PERIOD);
        AbstractBlockProvider db = new AbstractBlockProvider() {
            public Block getLastBlock() { return current; }
            public Block getMainChainBlockByHeight(int height) {
                if (height == previous.getBlockNo()) return previous;
                return height == current.getBlockNo() ? current : null;
            }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        assertArrayEquals(previous.getBlockPrev(), MainnetHeaders.fromWallet(db, NO_DOWNLOAD).anchorParent());
        previous.setBlockTime(previous.getBlockTime() + 1);
        MainnetHeaders replay = MainnetHeaders.fromWallet(db, NO_DOWNLOAD);
        assertArrayEquals(current.getBlockPrev(), replay.anchorParent());
        replay.append(new Block(Utils.hexStringToByteArray(RETARGET)));
        assertEquals(NEXT_PERIOD, replay.tip().getBlockNo());
    }

    static class Wallet extends AbstractBlockProvider {
        final int height = periodStart().getBlockNo();
        final Block first = new Block(Utils.hexStringToByteArray(FIRST));
        final Block tip = new Block(Utils.hexStringToByteArray(SECOND));
        Block start;
        boolean missingFirst;
        int writes;

        Wallet() {
            first.setMain(true);
            first.setBlockNo(height + 1);
            tip.setMain(true);
            tip.setBlockNo(height + 2);
        }
        public Block getLastBlock() { return tip; }
        public Block getMainChainBlockByHeight(int h) {
            if (h == height) return start;
            return h == height + 1 && !missingFirst ? first : null;
        }
        public List<Block> getBlocksFrom(int h) {
            assertEquals(height, h);
            return missingFirst ? Arrays.asList(tip) : Arrays.asList(tip, first);
        }
        public void addBlock(Block block) {
            assertTrue(block.isMain());
            if (block.getBlockNo() == height + 1) {
                assertTrue(missingFirst);
                assertArrayEquals(first.getBlockHash(), block.getBlockHash());
                missingFirst = false;
            } else {
                assertNull(start);
                assertEquals(height, block.getBlockNo());
                start = block;
            }
            writes++;
        }
        public void repairMainChainBlock(Block old, Block block) { assertTrue(start == old); start = block; writes++; }
        public IDb getReadDb() { throw new AssertionError(); }
        public IDb getWriteDb() { throw new AssertionError(); }
    }

    @Test
    public void recoverOnlyTheMissingOrDamagedBoundaryThenReuseItOffline() throws Exception {
        for (boolean damaged : new boolean[]{false, true}) {
            Wallet db = new Wallet();
            if (damaged) {
                db.start = periodStart();
                db.start.setBlockTime(db.start.getBlockTime() + 1);
            }
            MainnetHeaders proof = MainnetHeaders.fromWallet(db, (height, hash) -> {
                assertEquals(db.height, height);
                assertArrayEquals(periodStart().getBlockHash(), hash);
                return periodStart();
            });
            assertTrue(db.start.isMain());
            assertEquals(1, db.writes);
            proof.append(periodStart());
            proof.append(db.first);
            proof.append(db.tip);
            assertEquals(db.tip.getBlockNo(), proof.syncStartHeight(db.tip, db));
            assertArrayEquals(proof.anchorParent(), MainnetHeaders.fromWallet(db, NO_DOWNLOAD).anchorParent());
            assertEquals(1, db.writes);
        }
    }

    @Test
    public void gapBeforeRetainedTipNeedsAnUnbrokenPeerProofBeforeWriting() throws Exception {
        Wallet db = new Wallet();
        db.missingFirst = true;
        MainnetHeaders base = MainnetHeaders.fromWallet(db, (height, hash) -> {
            assertEquals(db.height, height);
            assertNull(hash);
            return periodStart();
        });
        assertTrue(base.needsReplay());
        MainnetHeaders proof = base.prefix(base.anchorParent(), base.locators());
        proof.append(periodStart());
        proof.append(db.first.cloneAsHeader());
        try {
            proof.saveReplay(db);
            org.junit.Assert.fail("Peer stopped before the wallet tip");
        } catch (VerificationException expected) {
            assertEquals(0, db.writes);
        }
        proof.append(db.tip.cloneAsHeader());
        db.tip.setBlockNo(db.height + 3);
        try {
            proof.saveReplay(db);
            org.junit.Assert.fail("Wallet changed during verification");
        } catch (VerificationException expected) {
            assertEquals(0, db.writes);
        }
        db.tip.setBlockNo(db.height + 2);
        proof.saveReplay(db);
        assertEquals(2, db.writes);
        assertFalse(proof.needsReplay());
        assertArrayEquals(base.anchorParent(), MainnetHeaders.fromWallet(db, NO_DOWNLOAD).anchorParent());
        assertEquals(2, db.writes);
    }

    @Test
    public void repairTheMissingParentEvenWhenTheBoundaryIsPresent() throws Exception {
        Wallet db = new Wallet();
        db.start = periodStart();
        db.start.setMain(true);
        db.missingFirst = true;
        MainnetHeaders proof = MainnetHeaders.fromWallet(db, NO_DOWNLOAD).restart();
        assertTrue(proof.needsReplay());
        proof.append(periodStart());
        proof.append(db.first.cloneAsHeader());
        proof.append(db.tip.cloneAsHeader());
        assertEquals(0, db.writes);
        proof.saveReplay(db);
        assertEquals(1, db.writes);
        assertFalse(db.missingFirst);
        assertFalse(MainnetHeaders.fromWallet(db, NO_DOWNLOAD).needsReplay());
    }

    // The wallet lost H+1 but retained the common parent H+2 and a stale tip H+3.
    static class ForkWallet extends Wallet {
        final TreeMap<Integer, Block> rows = new TreeMap<>();
        final Block stale = new TestHeader(tip, 1);
        final Block replacement = new TestHeader(tip, 2);

        ForkWallet() {
            start = periodStart();
            start.setMain(true);
            stale.setBlockNo(height + 3);
            for (Block block : Arrays.asList(start, tip, stale)) rows.put(block.getBlockNo(), block);
        }

        MainnetHeaders replay() throws Exception {
            MainnetHeaders proof = MainnetHeaders.fromWallet(this, NO_DOWNLOAD).restart();
            assertTrue(proof.needsReplay());
            for (Block block : Arrays.asList(start, first, tip, replacement)) proof.append(block);
            return proof;
        }

        void assertRejected(MainnetHeaders proof) {
            TreeMap<Integer, Block> before = new TreeMap<>(rows);
            try {
                proof.saveReplay(this);
                org.junit.Assert.fail("Unproven fork repaired the wallet");
            } catch (VerificationException expected) {
                assertTrue(proof.needsReplay());
                assertEquals(0, writes);
                assertEquals(before, rows);
            }
        }

        public Block getLastBlock() { return rows.lastEntry().getValue(); }
        public Block getMainChainBlockByHeight(int h) { return rows.get(h); }
        public Block getBlock(byte[] hash) { return getMainChainBlock(hash); }
        public Block getMainChainBlock(byte[] hash) {
            for (Block block : rows.values()) if (Arrays.equals(block.getBlockHash(), hash)) return block;
            return null;
        }
        public List<Block> getBlocksFrom(int h) {
            return new ArrayList<>(rows.tailMap(h, false).descendingMap().values());
        }
        public void addBlock(Block block) {
            assertTrue(block.isMain());
            assertNull(rows.put(block.getBlockNo(), block));
            writes++;
        }
        public void addBlocks(List<Block> blocks) { for (Block block : blocks) addBlock(block); }
        public void removeBlock(byte[] hash) { rows.remove(getMainChainBlock(hash).getBlockNo()); }
        public void cleanOldBlock() {}
        public Block getLastOrphanBlock() { return null; }
        public int getBlockCount() { return rows.size(); }
    }

    @Test public void repairGapBeforeReorganizingOnlyTheStaleTip() throws Exception {
        ForkWallet db = new ForkWallet();
        MainnetHeaders proof = db.replay();
        Block next = new TestHeader(db.replacement, 3);
        proof.append(next);
        proof.saveReplay(db);
        assertFalse(proof.needsReplay());
        assertEquals(1, db.writes);
        assertArrayEquals(db.first.getBlockHash(), db.rows.get(db.height + 1).getBlockHash());
        assertSame(db.stale, db.getLastBlock());
        assertEquals(db.height + 2, proof.syncStartHeight(db.getLastBlock(), db));
        assertEquals(next.getBlockNo(), proof.filteredReplayTarget());
    }

    @Test public void replayRequiresStrictlyMoreWorkEvenForALongerFork() throws Exception {
        ForkWallet equal = new ForkWallet();
        equal.assertRejected(equal.replay());

        ForkWallet weaker = new ForkWallet();
        weaker.stale.setBlockBits(0x17008000L);
        weaker.stale.setBlockHash(weaker.stale.calculateHash());
        MainnetHeaders proof = weaker.replay();
        proof.append(new TestHeader(weaker.replacement, 3));
        weaker.assertRejected(proof);
    }

    @Test public void replayCannotReplaceAMissingOrConflictingParent() throws Exception {
        ForkWallet db = new ForkWallet();
        db.rows.remove(db.height + 2);
        MainnetHeaders proof = db.replay();
        proof.append(new TestHeader(db.replacement, 3));
        db.assertRejected(proof);
        Block conflict = new TestHeader(db.first, 4);
        conflict.setBlockNo(db.height + 2);
        db.rows.put(db.height + 2, conflict);
        db.assertRejected(proof);
    }

    @Test public void replayRejectsAForkBelowTheWalletTip() throws Exception {
        ForkWallet db = new ForkWallet();
        MainnetHeaders proof = MainnetHeaders.fromWallet(db, NO_DOWNLOAD).restart();
        proof.append(db.start);
        proof.append(db.first);
        Block otherParent = new TestHeader(db.first, 4);
        proof.append(otherParent);
        try {
            proof.append(new TestHeader(otherParent, 5));
            org.junit.Assert.fail("Replay accepted a different parent for the wallet tip");
        } catch (VerificationException expected) {
            assertSame(otherParent, proof.tip());
            assertEquals(0, db.writes);
        }
    }

    @Test public void replayRejectsChangedHistoryOrTipBeforeWriting() throws Exception {
        ForkWallet db = new ForkWallet();
        MainnetHeaders proof = db.replay();
        proof.append(new TestHeader(db.replacement, 3));
        Block conflict = new TestHeader(db.start, 4);
        conflict.setBlockNo(db.height + 1);
        db.rows.put(db.height + 1, conflict);
        db.assertRejected(proof);
        db.rows.remove(db.height + 1);
        db.rows.put(db.height + 3, db.replacement);
        db.assertRejected(proof);
    }

    @Test
    public void rejectMislabelledCandidateAndRetryOnlyForTheUnchangedWallet() throws Exception {
        Wallet db = new Wallet();
        db.missingFirst = true;
        Block wrong = db.first.cloneAsHeader();
        wrong.setBlockNo(db.height);
        MainnetHeaders base = MainnetHeaders.fromWallet(db, (height, hash) -> wrong);
        MainnetHeaders proof = base.restart();
        proof.append(db.first.cloneAsHeader());
        assertFalse(proof.missingRestoreTip(db.height + 1));
        assertTrue(proof.missingRestoreTip(db.height + 2));
        try {
            proof.append(db.tip.cloneAsHeader());
            org.junit.Assert.fail("Wallet tip appeared at the wrong height");
        } catch (VerificationException expected) {
            assertEquals(0, db.writes);
        }
        db.tip.setBlockNo(db.height + 3);
        try {
            base.retryReplay(periodStart(), db);
            org.junit.Assert.fail("Wallet changed before API fallback");
        } catch (VerificationException expected) {
            assertEquals(0, db.writes);
        }
        db.tip.setBlockNo(db.height + 2);
        proof = base.retryReplay(periodStart(), db);
        proof.append(periodStart());
        proof.append(db.first.cloneAsHeader());
        proof.append(db.tip.cloneAsHeader());
        proof.saveReplay(db);
        assertEquals(2, db.writes);
    }

    @Test
    public void onlyDiscrepantInitialProofsSuggestABoundaryCheck() {
        Block start = periodStart();
        MainnetHeaders proof = new MainnetHeaders(start);
        int height = start.getBlockNo();
        proof.append(start);
        assertEquals(0, proof.suggestedHeight(height, true));
        assertEquals(0, proof.suggestedHeight(height + 1, false));
        assertEquals(height, proof.suggestedHeight(height + 1, true));
        assertEquals(height + 2016, proof.suggestedHeight(height + 2016, true));
        assertEquals(height - 2016, proof.suggestedHeight(height - 2016, false));
        assertEquals(0, proof.suggestedHeight(height - 1, false));
        assertEquals(0, proof.suggestedHeight(Integer.MAX_VALUE, true));
    }

    @Test
    public void rejectWrongBoundaryOrBrokenSuffixWithoutWriting() throws Exception {
        for (int bad = 0; bad < 4; bad++) {
            Wallet db = new Wallet();
            Block candidate = periodStart();
            if (bad == 0) candidate.setBlockNo(NEXT_PERIOD);
            if (bad == 1) candidate.setBlockHash(new byte[32]);
            if (bad == 2) db.tip.setBlockTime(db.tip.getBlockTime() + 1);
            if (bad == 3) db.first.setBlockNo(db.height + 2);
            try {
                MainnetHeaders.fromWallet(db, (height, hash) -> candidate);
                org.junit.Assert.fail("Invalid recovery accepted");
            } catch (VerificationException expected) {
                assertEquals(0, db.writes);
                assertNull(db.start);
            }
        }
    }

    @Test
    public void retryBelowThePeersTipWithoutTrustingItsHeight() {
        Block seed = periodStart();
        MainnetHeaders cache = new MainnetHeaders(seed);
        Block first = new Block(Utils.hexStringToByteArray(FIRST));
        cache.append(seed);
        cache.append(first);
        cache.append(new Block(Utils.hexStringToByteArray(SECOND)));
        assertArrayEquals(first.getBlockHash(), cache.locators().get(0));
        List<byte[]> retry = cache.retryLocators(first.getBlockNo());
        assertArrayEquals(seed.getBlockHash(), retry.get(0));
        assertNull(cache.prefix(first.getBlockHash(), retry));
        MainnetHeaders replay = cache.prefix(seed.getBlockHash(), retry);
        replay.append(first);
        assertTrue(replay.compareWork(cache) < 0);
        assertArrayEquals(seed.getBlockPrev(), cache.retryLocators(seed.getBlockNo()).get(0));
        assertArrayEquals(seed.getBlockHash(), cache.retryLocators(0xffffffffL).get(0));
    }

    @Test public void missingPreviousPeriodKeepsOnlyTheScanTargetForTheSameMainChain() {
        MainnetHeaders proof = verifiedThrough(INTERVAL);
        Block checkpoint = proof.tip();
        ForkWallet db = new ForkWallet();
        db.rows.clear();
        db.rows.put(db.height, db.start);
        db.rows.put(checkpoint.getBlockNo(), checkpoint);
        int target = checkpoint.getBlockNo() + 2;
        byte[] pending = proof.resumeRecord(checkpoint, target);
        assertNull(MainnetHeaders.restore(pending, db));
        assertEquals(target, MainnetHeaders.pendingReplayTarget(pending, db));
        assertEquals(0, MainnetHeaders.pendingReplayTarget(proof.resumeRecord(checkpoint), db));

        pending[pending.length - 33] ^= 1;
        assertEquals(0, MainnetHeaders.pendingReplayTarget(pending, db));
        pending[pending.length - 33] ^= 1;
        proof.append(new TestHeader(checkpoint, 1));
        db.rows.put(proof.tip().getBlockNo(), proof.tip());
        assertEquals(target, MainnetHeaders.pendingReplayTarget(pending, db));
        db.rows.remove(checkpoint.getBlockNo());
        assertEquals(0, MainnetHeaders.pendingReplayTarget(pending, db));
        Block other = new Block(Utils.hexStringToByteArray(RETARGET));
        other.setBlockNo(checkpoint.getBlockNo());
        other.setMain(true);
        db.rows.put(other.getBlockNo(), other);
        assertEquals(0, MainnetHeaders.pendingReplayTarget(pending, db));
        db.rows.put(checkpoint.getBlockNo(), checkpoint);
        proof.append(new TestHeader(proof.tip(), 2));
        db.rows.put(proof.tip().getBlockNo(), proof.tip());
        assertEquals(0, MainnetHeaders.pendingReplayTarget(pending, db));
    }

    @Test
    public void resumeOnlyFromVerifiedWalletHeaders() {
        final Block first = new Block(Utils.hexStringToByteArray(FIRST));
        final Block seed = periodStart();
        seed.setMain(true);
        first.setMain(true);
        AbstractBlockProvider db = new AbstractBlockProvider() {
            public Block getLastBlock() { return first; }
            public List<Block> getBlocksFrom(int height) { return Arrays.asList(first, seed); }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        MainnetHeaders original = new MainnetHeaders(seed);
        original.append(seed);
        original.append(first);
        byte[] record = original.resumeRecord(first);
        assertArrayEquals(Utils.hexStringToByteArray(LEGACY_RECORD), record);
        assertArrayEquals(record, original.resumeRecord(first, first.getBlockNo()));
        byte[] pending = original.resumeRecord(first, first.getBlockNo() + 1);
        assertEquals(first.getBlockNo() + 1, MainnetHeaders.restore(pending, db).filteredReplayTarget());
        pending[pending.length - 33] ^= 1;
        assertNull(MainnetHeaders.restore(pending, db));
        assertNull(MainnetHeaders.restore(null, db));
        MainnetHeaders restored = MainnetHeaders.restore(record, db);
        assertEquals(0, restored.filteredReplayTarget());
        assertEquals(0, restored.compareWork(original));
        assertArrayEquals(seed.getBlockHash(), restored.locators().get(0));
        MainnetHeaders replay = restored.prefix(seed.getBlockHash(), restored.locators());
        replay.append(first);
        replay.append(new Block(Utils.hexStringToByteArray(SECOND)));
        assertTrue(replay.compareWork(restored) > 0);
        assertEquals(first.getBlockNo(), restored.tip().getBlockNo());
        assertNull(restored.prefix(new byte[32], restored.locators()));
        assertNull(restored.prefix(first.getBlockHash(), restored.locators()));
        record[40] ^= 1;
        assertNull(MainnetHeaders.restore(record, db));
        record[40] ^= 1;
        first.setMain(false);
        assertNull(MainnetHeaders.restore(record, db));
        first.setMain(true);
        seed.setBlockTime(seed.getBlockTime() + 1);
        assertNull(MainnetHeaders.restore(record, db));
    }

    @Test
    public void waitForMoreWorkBeforeSwitchingForks() {
        final Block checkpoint = periodStart();
        MainnetHeaders headers = new MainnetHeaders(checkpoint);
        headers.append(checkpoint);
        Block first = new Block(Utils.hexStringToByteArray(FIRST));
        headers.append(first);

        // A stored block on the competing branch has the same parent and difficulty.
        Block localTip = first.cloneAsHeader();
        localTip.setBlockHash(new byte[32]);
        AbstractBlockProvider history = new AbstractBlockProvider() {
            public Block getMainChainBlock(byte[] hash) {
                return Arrays.equals(hash, checkpoint.getBlockHash()) ? checkpoint : null;
            }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        assertEquals(-1, headers.syncStartHeight(localTip, history));
        assertEquals(first.getBlockNo(), headers.syncStartHeight(first, history));
        headers.append(new Block(Utils.hexStringToByteArray(SECOND)));
        assertEquals(checkpoint.getBlockNo(), headers.syncStartHeight(localTip, history));
        assertEquals(first.getBlockNo(), headers.syncStartHeight(first, history));
        // A shorter local suffix can also have more accumulated work.
        localTip.setBlockBits(0x17008000L);
        assertEquals(-1, headers.syncStartHeight(localTip, history));
    }

    @Test
    public void rollbackToTheCheckpointParentStoresOnlyAPendingScan() {
        ForkWallet db = new ForkWallet();
        Block parent = db.start;
        db.rows.clear();
        parent.setBlockNo(db.height - 1);
        db.rows.put(parent.getBlockNo(), parent);
        Block checkpoint = new TestHeader(parent, 7);
        checkpoint.setBlockNo(db.height);
        MainnetHeaders proof = new MainnetHeaders(checkpoint);
        proof.append(checkpoint);
        proof.append(new TestHeader(checkpoint, 8));
        int target = proof.tip().getBlockNo();
        assertNull(proof.resumeRecord(parent));
        byte[] record = proof.resumeRecord(parent, target);
        assertNotNull(record);
        assertEquals(104, record.length);
        assertEquals(target, MainnetHeaders.pendingReplayTarget(record, db));
        assertNull(MainnetHeaders.restore(record, db));
        parent.setBlockHash(new byte[32]);
        assertNull(proof.resumeRecord(parent, target));
        assertEquals(0, MainnetHeaders.pendingReplayTarget(record, db));
    }

    @Test
    public void recoverForkAtCheckpointOnlyWithKnownParentAndMoreWork() {
        Block checkpoint = periodStart();
        MainnetHeaders headers = new MainnetHeaders(checkpoint);
        headers.append(checkpoint);
        Block fork = checkpoint.cloneAsHeader();
        fork.setBlockHash(new byte[32]);
        final Block parent = new Block();
        parent.setBlockNo(checkpoint.getBlockNo() - 1);
        parent.setBlockHash(checkpoint.getBlockPrev());
        AbstractBlockProvider history = new AbstractBlockProvider() {
            public Block getMainChainBlock(byte[] hash) {
                return Arrays.equals(hash, parent.getBlockHash()) ? parent : null;
            }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        assertEquals(-1, headers.syncStartHeight(fork, history));
        headers.append(new Block(Utils.hexStringToByteArray(FIRST)));
        assertEquals(parent.getBlockNo(), headers.syncStartHeight(fork, history));
        parent.setBlockHash(new byte[32]);
        fork.setBlockPrev(parent.getBlockHash());
        assertEquals(-1, headers.syncStartHeight(fork, history));
    }

    @Test
    public void verifyNextMainnetDifficultyPeriod() {
        Block previous = new Block();
        previous.setBlockNo(NEXT_PERIOD - 1);
        previous.setBlockTime(1797059766);
        previous.setBlockBits(0x1701f0a3L);
        Block retarget = new Block(Utils.hexStringToByteArray(RETARGET));
        retarget.verifyHeader();
        retarget.verifyDifficultyFromPreviousBlock(previous, periodStart().getBlockTime());
    }

    @Test(expected = VerificationException.class)
    public void rejectRetargetWhenTheFirstBlockOfThePeriodIsMissing() {
        Block previous = new Block();
        previous.setBlockNo(NEXT_PERIOD - 1);
        previous.setBlockHash(new byte[32]);
        Block next = new Block() {
            int lookups;
            @Override public Block get(byte[] hash) {
                return ++lookups == BitherjSettings.BLOCK_DIFFICULTY_INTERVAL ? null : previous;
            }
        };
        next.verifyDifficultyFromPreviousBlock(previous);
    }

    @Test(expected = VerificationException.class)
    public void requireCheckpointAtStartOfProof() {
        new MainnetHeaders(periodStart()).append(new Block(Utils.hexStringToByteArray(FIRST)));
    }

    @Test
    public void rejectedHeaderLeavesVerifiedTipIntact() {
        Block checkpoint = periodStart();
        MainnetHeaders headers = new MainnetHeaders(checkpoint);
        headers.append(checkpoint);
        try {
            headers.append(new Block(Utils.hexStringToByteArray(SECOND)));
            org.junit.Assert.fail("Missing parent");
        } catch (VerificationException expected) {
            assertEquals(checkpoint, headers.tip());
        }
        headers.append(new Block(Utils.hexStringToByteArray(FIRST)));
        assertTrue(headers.matches(checkpoint.getBlockHash(), checkpoint.getBlockNo()));
    }
}
