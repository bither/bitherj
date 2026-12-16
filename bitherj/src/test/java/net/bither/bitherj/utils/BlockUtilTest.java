package net.bither.bitherj.utils;

import net.bither.bitherj.AbstractApp;
import net.bither.bitherj.ISetting;
import net.bither.bitherj.NotificationService;
import net.bither.bitherj.api.BlockChainDownloadSpvApi;
import net.bither.bitherj.api.MempoolSpaceDownloadSpvApi;
import net.bither.bitherj.api.http.BitherUrl;
import net.bither.bitherj.api.http.HttpException;
import net.bither.bitherj.core.Block;
import net.bither.bitherj.core.BlockChain;
import net.bither.bitherj.core.TestImplAbstractApp;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IBlockProvider;
import net.bither.bitherj.db.imp.AbstractBlockProvider;
import net.bither.bitherj.db.imp.base.IDb;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.utils.BlockUtil.SpvSource;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;

import static net.bither.bitherj.utils.BlockUtil.SpvSource.*;
import static org.junit.Assert.*;

public class BlockUtilTest {
    private static final int HEIGHT = 314496;
    private static final String PREV = "00000000000000003711b624fbde8c77d4c7e25334cfa8bc176b7248ca67b24b";
    private static final String ROOT = "d1ce608b0e83f5b0c134d27ea6952fc55bc68b5ccf0490bbb47ea1906a7075d0";
    private final Block seed = new Block(2, PREV, ROOT, 1407474112, 406305378, 2798738616L, HEIGHT);
    private final IBlockProvider oldDb = AbstractDb.blockProvider;
    private final ISetting oldSettings = AbstractApp.bitherjSetting;
    private final NotificationService oldNotifications = AbstractApp.notificationService;
    private final List<SpvSource> calls = new ArrayList<>();
    private final List<Boolean> broadcasts = new ArrayList<>();
    private Block stored;
    private boolean dropWrite;
    private BlockChain chain;

    @Before public void setUp() {
        TestImplAbstractApp app = new TestImplAbstractApp();
        AbstractApp.bitherjSetting = app.initSetting();
        AbstractApp.notificationService = (NotificationService) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class[]{NotificationService.class}, (proxy, method, args) -> {
                    assertEquals("sendBroadcastGetSpvBlockComplete", method.getName());
                    assertEquals(AbstractApp.bitherjSetting.getDownloadSpvFinish(), args[0]);
                    broadcasts.add((Boolean) args[0]);
                    return null;
                });
        AbstractDb.blockProvider = new AbstractBlockProvider() {
            public void cleanOldBlock() {}
            public Block getLastBlock() { return stored; }
            public Block getLastOrphanBlock() { return null; }
            public int getBlockCount() { return stored == null ? 0 : 1; }
            public void addBlock(Block block) {
                assertNull(stored);
                if (!dropWrite) stored = block;
            }
            public IDb getReadDb() { throw new AssertionError(); }
            public IDb getWriteDb() { throw new AssertionError(); }
        };
        chain = app.newBlockChain();
    }

    @After public void tearDown() {
        AbstractDb.blockProvider = oldDb;
        AbstractApp.bitherjSetting = oldSettings;
        AbstractApp.notificationService = oldNotifications;
    }

    @Test public void mempoolSuccessStopsRequestsAndReusesTheStoredTip() throws Exception {
        assertEquals(HEIGHT - 2016, BlockUtil.periodStart(HEIGHT));
        assertEquals(HEIGHT - 2016, BlockUtil.periodStart(HEIGHT + 4));
        assertEquals(HEIGHT, BlockUtil.periodStart(HEIGHT + 5));
        assertEquals(HEIGHT, BlockUtil.periodStart(HEIGHT + 2015));
        Block block = BlockUtil.downloadSpvBlock(chain, source -> {
            calls.add(source);
            MempoolSpaceDownloadSpvApi api = new MempoolSpaceDownloadSpvApi(HEIGHT);
            api.setResult("[{\"id\":\"" + seed.getHashAsString().toLowerCase(java.util.Locale.US)
                    + "\",\"height\":314496,\"version\":2,\"previousblockhash\":\"" + PREV
                    + "\",\"merkle_root\":\"" + ROOT + "\",\"timestamp\":1407474112,\"bits\":406305378,\"nonce\":2798738616}]");
            return api.getResult();
        });
        assertEquals(Collections.singletonList(MEMPOOL_SPACE), calls);
        assertArrayEquals(seed.getBlockHash(), block.getBlockHash());
        assertSame(block, stored);
        assertTrue(block.isMain());
        assertEquals(Collections.singletonList(true), broadcasts);
        assertSame(block, BlockUtil.downloadSpvBlock(chain, source -> { throw new AssertionError(source); }));
    }

    @Test public void rejectInconsistentApiHashesAndMissingMempoolId() throws Exception {
        assertTrue(BitherUrl.BITHER_GET_ONE_SPVBLOCK_API.startsWith("https://"));
        JSONObject json = new JSONObject().put("height", HEIGHT).put("block_no", HEIGHT)
                .put("version", 2).put("ver", 2).put("previousblockhash", PREV).put("prev_block", PREV)
                .put("merkle_root", ROOT).put("mrkl_root", ROOT).put("time", 1407474112)
                .put("timestamp", 1407474112).put("bits", 406305378).put("nonce", 2798738616L);
        try {
            BlockUtil.formatStoreBlockFromMempoolSpaceInfo(json);
            fail("Missing mempool id");
        } catch (org.json.JSONException expected) {
            assertFalse(json.has("id"));
        }
        json.put("id", PREV).put("hash", PREV);
        try {
            BlockUtil.fetchSpvBlock(source -> {
                calls.add(source);
                if (source == MEMPOOL_SPACE) return BlockUtil.formatStoreBlockFromMempoolSpaceInfo(json);
                if (source == BITHER) return BlockUtil.formatStoredBlock(json);
                return BlockUtil.formatStoreBlockFromBlockChainInfo(json);
            }, HEIGHT, null);
            fail("Inconsistent API hashes");
        } catch (VerificationException expected) {
            assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
            assertNull(stored);
        }
    }

    @Test public void fallsBackToBitherAfterNetworkError() throws Exception {
        BlockUtil.downloadSpvBlock(chain, source -> {
            calls.add(source);
            if (source == MEMPOOL_SPACE) throw new IOException("timeout");
            JSONObject response = new JSONObject().put("block_no", HEIGHT).put("ver", 2)
                    .put("prev_block", PREV).put("mrkl_root", ROOT).put("time", 1407474112)
                    .put("bits", 406305378).put("nonce", 2798738616L);
            return BlockUtil.formatStoredBlock(response);
        });
        assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER), calls);
        assertArrayEquals(seed.getBlockHash(), stored.getBlockHash());
        assertEquals(Collections.singletonList(true), broadcasts);
    }

    @Test public void invalidBoundaryAndBadProofOfWorkFallThroughToBlockchainInfo() throws Exception {
        BlockUtil.downloadSpvBlock(chain, source -> {
            calls.add(source);
            if (source == MEMPOOL_SPACE) {
                Block wrongHeight = seed.cloneAsHeader();
                wrongHeight.setBlockNo(HEIGHT + 1);
                return wrongHeight;
            }
            if (source == BITHER) return new Block(2, PREV, ROOT, 1407474112, 406305378, 0, HEIGHT);
            BlockChainDownloadSpvApi api = new BlockChainDownloadSpvApi(HEIGHT);
            api.setResult("{\"blocks\":[{\"main_chain\":false},{\"main_chain\":true,\"height\":314496,\"ver\":2,\"prev_block\":\"" + PREV
                    + "\",\"mrkl_root\":\"" + ROOT + "\",\"time\":1407474112,\"bits\":406305378,\"nonce\":2798738616}]}");
            return api.getResult();
        });
        assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
        assertArrayEquals(seed.getBlockHash(), stored.getBlockHash());
        assertEquals(Collections.singletonList(true), broadcasts);
    }

    private static class BlockchainResponse extends BlockChainDownloadSpvApi {
        BlockchainResponse() { super(HEIGHT); }

        String read(String body) throws IOException {
            return readResponse(new ByteArrayInputStream(body.getBytes("UTF-8")));
        }
    }

    @Test public void blockchainInfoSkipsTransactionsAndRetainsFieldsAfterThem() throws Exception {
        BlockchainResponse api = new BlockchainResponse();
        String prefix = "{\"blocks\":[{\"main_chain\":false,\"tx\":[]},{\"height\":314496,\"tx\":[";
        String suffix = "],\"main_chain\":true,\"ver\":2,\"prev_block\":\"" + PREV + "\",\"mrkl_root\":\"" + ROOT
                + "\",\"time\":1407474112,\"bits\":406305378,\"nonce\":2798738616}]}";
        char[] script = new char[128 * 1024];
        Arrays.fill(script, 'a');
        String tx = "{\"inputs\":[{\"script\":" + JSONObject.quote(new String(script) + "\"]\\[") + "}]}";
        String headers = api.read(prefix + tx + suffix);
        assertEquals(prefix + suffix, headers);
        api.setResult(headers);
        assertArrayEquals(seed.getBlockHash(), api.getResult().getBlockHash());
    }

    @Test(expected = IOException.class)
    public void blockchainInfoRejectsTruncatedTransactionArrays() throws Exception {
        new BlockchainResponse().read("{\"blocks\":[{\"tx\":[{\"inputs\":[]}");
    }

    @Test(expected = IOException.class)
    public void blockchainInfoBoundsTheRetainedHeaderData() throws Exception {
        char[] padding = new char[128 * 1024];
        Arrays.fill(padding, ' ');
        new BlockchainResponse().read("{\"blocks\":[" + new String(padding) + "]}");
    }

    @Test public void walletRecoveryRejectsWrongHashAndWrongPeriodBeforeAcceptingTheNextApi() throws Exception {
        Block result = BlockUtil.fetchSpvBlock(source -> {
            calls.add(source);
            if (source == MEMPOOL_SPACE) {
                Block wrongHash = seed.cloneAsHeader();
                wrongHash.setBlockHash(new byte[32]);
                return wrongHash;
            }
            if (source == BITHER) {
                Block otherPeriod = seed.cloneAsHeader();
                otherPeriod.setBlockNo(HEIGHT + 2016);
                return otherPeriod;
            }
            return seed;
        }, HEIGHT, seed.getBlockHash());
        assertSame(seed, result);
        assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
        assertNull(stored);
        assertTrue(broadcasts.isEmpty());
    }

    @Test public void recoveryKeepsTimeoutWhenLaterSourcesCannotSupplyTheWalletBlock() throws Exception {
        IOException timeout = new java.net.SocketTimeoutException();
        try {
            BlockUtil.fetchSpvBlock(source -> {
                calls.add(source);
                if (source == MEMPOOL_SPACE) throw timeout;
                if (source == BITHER) {
                    Block otherPeriod = seed.cloneAsHeader();
                    otherPeriod.setBlockNo(HEIGHT + 2016);
                    return otherPeriod;
                }
                throw new HttpException(403);
            }, HEIGHT, seed.getBlockHash());
            fail("Expected recovery failure");
        } catch (IOException failure) {
            assertSame(timeout, failure);
        }
        assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
    }

    @Test public void recoveryKeepsTemporaryFailureAcrossRejectedCandidates() throws Exception {
        HttpException unavailable = new HttpException(503);
        Callable<Block> candidates = BlockUtil.recoveryCandidates(HEIGHT, source -> {
            calls.add(source);
            if (source == MEMPOOL_SPACE) throw unavailable;
            return source == BITHER ? seed : null;
        });
        assertSame(seed, candidates.call());
        try {
            candidates.call();
            fail("Expected recovery failure after the peer rejected the candidate");
        } catch (HttpException failure) {
            assertSame(unavailable, failure);
        }
        assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
    }

    @Test public void recoverySkipsRepeatedCandidatesAndStopsAfterTheLastSource() throws Exception {
        Callable<Block> candidates = BlockUtil.recoveryCandidates(HEIGHT, source -> {
            calls.add(source);
            return seed.cloneAsHeader();
        });
        assertArrayEquals(seed.getBlockHash(), candidates.call().getBlockHash());
        assertEquals(Collections.singletonList(MEMPOOL_SPACE), calls);
        try {
            candidates.call();
            fail("Duplicate recovery candidate");
        } catch (VerificationException expected) {
            assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
            assertNull(stored);
        }
    }

    @Test public void reportsFinalFailureOnceAndCanRetryFromTheFirstSource() throws Exception {
        IOException last = new IOException("unavailable");
        try {
            BlockUtil.downloadSpvBlock(chain, source -> {
                calls.add(source);
                if (source == MEMPOOL_SPACE) return null;
                if (source == BITHER) throw new IOException("timeout");
                throw last;
            });
            fail("Expected last API error");
        } catch (IOException failure) {
            assertSame(last, failure);
        }
        assertEquals(Arrays.asList(MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO), calls);
        assertNull(stored);
        assertNull(chain.getLastBlock());
        assertFalse(AbstractApp.bitherjSetting.getDownloadSpvFinish());
        assertFalse(AbstractApp.bitherjSetting.getBitherjDoneSyncFromSpv());
        assertEquals(Collections.singletonList(false), broadcasts);
        BlockUtil.downloadSpvBlock(chain, source -> { assertEquals(MEMPOOL_SPACE, source); return seed; });
        assertEquals(Arrays.asList(false, true), broadcasts);
    }

    @Test public void missingLastResponseIsAnExplicitFailure() throws Exception {
        try {
            BlockUtil.downloadSpvBlock(chain, source -> null);
            fail("Expected missing block");
        } catch (VerificationException expected) {
            assertEquals(Collections.singletonList(false), broadcasts);
            assertNull(stored);
        }
    }

    @Test public void failedWriteDoesNotPublishAnInMemoryTipOrTryAnotherApi() throws Exception {
        dropWrite = true;
        try {
            BlockUtil.downloadSpvBlock(chain, source -> { calls.add(source); return seed; });
            fail("Expected failed storage");
        } catch (VerificationException expected) {
            assertEquals(Collections.singletonList(MEMPOOL_SPACE), calls);
            assertEquals(Collections.singletonList(false), broadcasts);
            assertNull(chain.getLastBlock());
        }
        dropWrite = false;
        assertSame(seed, BlockUtil.downloadSpvBlock(chain, source -> seed));
        assertEquals(Arrays.asList(false, true), broadcasts);
    }

    @Test public void interruptedRestoreKeepsTheWalletTipAndWaitsForPeerConfirmation() throws Exception {
        seed.setMain(true);
        stored = seed;
        chain = new TestImplAbstractApp().newBlockChain();
        AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
        Block block = BlockUtil.downloadSpvBlock(chain, source -> { throw new AssertionError(source); });
        assertSame(seed, block);
        assertFalse(AbstractApp.bitherjSetting.getDownloadSpvFinish());
        assertTrue(broadcasts.isEmpty());
    }
}
