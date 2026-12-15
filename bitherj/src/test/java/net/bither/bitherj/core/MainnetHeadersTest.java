package net.bither.bitherj.core;

import net.bither.bitherj.db.imp.AbstractBlockProvider;
import net.bither.bitherj.db.imp.base.IDb;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.utils.Utils;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class MainnetHeadersTest {
    // Public mainnet headers 977760 through 977762, serialized in wire order.
    private static final String CHECKPOINT =
            "0040bf31bfddb3ed4ce890a6cd46f25dfc6c8b324096898e894c01000000000000000000"
            + "a65c6dc9d964e093e833374e7905849eef42f34000bc039f960f9e2d8c4d5edc6012096ba3f00117c42a2697";
    private static final String FIRST =
            "00e0612bcc45f3139f1d66c4581387c98d8e7f218b9eb49e184101000000000000000000"
            + "1e43326b22ada439afa59d595f75c5e76a1043fb4c3a9f581b23e740f4fca35f4a16096ba3f00117dc1d2d22";
    private static final String SECOND =
            "00e016281f88f4b7d44cda00aee0636d4cc52e5fa40d3bcd90a300000000000000000000"
            + "1d94b6699456192d35c49b0838b3d37b257f1e13f0ae4b283c5b54396e605c2f3d17096ba3f001172b2c468a";

    @Test
    public void retryBelowThePeersTipWithoutTrustingItsHeight() {
        MainnetHeaders cache = new MainnetHeaders();
        Block seed = MainnetHeaders.checkpoint();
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
        assertArrayEquals(MainnetHeaders.CHECKPOINT_PARENT, cache.retryLocators(seed.getBlockNo()).get(0));
        assertArrayEquals(seed.getBlockHash(), cache.retryLocators(0xffffffffL).get(0));
    }

    @Test
    public void resumeOnlyFromVerifiedWalletHeaders() {
        final Block first = new Block(Utils.hexStringToByteArray(FIRST));
        final Block seed = MainnetHeaders.checkpoint();
        assertArrayEquals(new Block(Utils.hexStringToByteArray(CHECKPOINT)).getBlockHash(), seed.getBlockHash());
        seed.setMain(true);
        first.setMain(true);
        AbstractBlockProvider db = new AbstractBlockProvider() {
            public Block getLastBlock() { return first; }
            public List<Block> getBlocksFrom(int height) { return Arrays.asList(first, seed); }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        MainnetHeaders original = new MainnetHeaders();
        original.append(seed);
        original.append(first);
        byte[] record = original.resumeRecord(first);
        assertNull(MainnetHeaders.restore(null, db));
        MainnetHeaders restored = MainnetHeaders.restore(record, db);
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
        MainnetHeaders headers = new MainnetHeaders();
        final Block checkpoint = new Block(Utils.hexStringToByteArray(CHECKPOINT));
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
    public void recoverForkAtCheckpointOnlyWithKnownParentAndMoreWork() {
        MainnetHeaders headers = new MainnetHeaders();
        Block checkpoint = new Block(Utils.hexStringToByteArray(CHECKPOINT));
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
        previous.setBlockNo(979775);
        previous.setBlockTime(1797059766);
        previous.setBlockBits(0x1701f0a3L);
        Block retarget = new Block(Utils.hexStringToByteArray(
                "00e0a628f35c793db65a724843b054e894fe3aca2b233df807b901000000000000000000"
                + "07c800182295e6278f4f7478317b213d1b542c2dde120eafe214855d495c94add8f41c6b09170217400abc28"));
        retarget.verifyHeader();
        retarget.verifyDifficultyFromPreviousBlock(previous, new Block(Utils.hexStringToByteArray(CHECKPOINT)).getBlockTime());
    }

    @Test(expected = VerificationException.class)
    public void requireCheckpointAtStartOfProof() {
        new MainnetHeaders().append(new Block(Utils.hexStringToByteArray(FIRST)));
    }

    @Test
    public void rejectedHeaderLeavesVerifiedTipIntact() {
        MainnetHeaders headers = new MainnetHeaders();
        Block checkpoint = new Block(Utils.hexStringToByteArray(CHECKPOINT));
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
