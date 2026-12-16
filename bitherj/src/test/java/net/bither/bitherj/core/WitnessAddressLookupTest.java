package net.bither.bitherj.core;

import net.bither.bitherj.db.IBlockProvider;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.message.BitcoinSerializer;
import net.bither.bitherj.message.GetDataMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.NotFoundMessage;
import net.bither.bitherj.message.VersionMessage;
import net.bither.bitherj.utils.InventoryItem;
import net.bither.bitherj.utils.Utils;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static net.bither.bitherj.utils.Utils.bytesToHexString;
import static net.bither.bitherj.utils.Utils.hexStringToByteArray;
import static org.junit.Assert.*;

public class WitnessAddressLookupTest {
    private static final int HEIGHT = 950000;
    private static final String ZERO = bytesToHexString(new byte[32]);
    private static final String PUB = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    private static final String SENDER = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    private static final String WITNESS = "02013021" + PUB;
    private static final String INPUT = digest("0102") + "0000000000ffffffff";
    private static final String P2SH = "17a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487";
    private static final String P2PKH = "1976a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
    private static final String BODY = "01" + INPUT + "01983a000000000000" + P2SH;
    private static final String STRIPPED = "02000000" + BODY + "00000000";
    private static final String FULL = "020000000001" + BODY + WITNESS + "00000000";

    private static String digest(String hex) {
        return bytesToHexString(Utils.doubleDigest(hexStringToByteArray(hex)));
    }

    // A coinbase with a real commitment to a synthetic receipt. Hashes are computed from
    // the raw bytes independently of the transaction and block decoders.
    private static byte[] witnessBlock() {
        return witnessBlock(FULL);
    }

    private static byte[] witnessBlock(String wire) {
        String commitment = digest(digest(ZERO + digest(wire)) + ZERO);
        String coinbase = "01" + ZERO + "ffffffff020101ffffffff010000000000000000266a24aa21a9ed" + commitment;
        String root = digest(digest("01000000" + coinbase + "00000000") + digest(STRIPPED));
        String header = "00000020" + ZERO + root + "01000000ffff001d00000000";
        return hexStringToByteArray(header + "02" + "010000000001" + coinbase + "0120" + ZERO + "00000000" + wire);
    }

    private final byte[] payload = witnessBlock();
    private final Block header = new Block(Arrays.copyOf(payload, Block.HEADER_SIZE));
    private final Tx receipt = new Tx(hexStringToByteArray(STRIPPED));
    private final List<In> writes = new ArrayList<>();
    private boolean reorg;

    public WitnessAddressLookupTest() {
        receipt.setBlockNo(HEIGHT);
        header.setBlockNo(HEIGHT);
        header.setMain(true);
    }

    private final IBlockProvider blocks = (IBlockProvider) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{IBlockProvider.class}, (p, method, args) -> {
                if (method.getName().equals("getMainChainBlockByHeight")) {
                    assertEquals(HEIGHT, args[0]);
                    return header;
                }
                if (method.getName().equals("getMainChainBlock")) {
                    assertArrayEquals(header.getBlockHash(), (byte[]) args[0]);
                    return reorg ? null : header;
                }
                throw new AssertionError(method.getName());
            });

    private final ITxProvider txs = (ITxProvider) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{ITxProvider.class}, (p, method, args) -> {
                assertEquals("completeInSignature", method.getName());
                for (Object in : (List<?>) args[0]) writes.add((In) in);
                return null;
            });

    private class TestPeer extends Peer {
        int requests;
        boolean unavailable;
        boolean drop;

        TestPeer(boolean witness) throws Exception {
            super(InetAddress.getByName("127.0.0.1"));
            state = State.Connecting;
            VersionMessage version = new VersionMessage(HEIGHT, true);
            version.localServices = VersionMessage.NODE_BLOOM | (witness ? VersionMessage.NODE_WITNESS : 1);
            processMessage(version);
            state = State.Connected;
        }

        @Override public void sendMessage(Message m) {
            if (state != State.Connected) return;
            assertTrue(m instanceof GetDataMessage);
            List<InventoryItem> items = ((GetDataMessage) m).getItems();
            assertEquals(Collections.singletonList(
                    new InventoryItem(InventoryItem.Type.WitnessBlock, header.getBlockHash())), items);
            requests++;
            try {
                if (drop) {
                    disconnect();
                } else if (unavailable) {
                    processMessage(new NotFoundMessage(items));
                } else {
                    BitcoinSerializer serializer = new BitcoinSerializer();
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    serializer.serialize("block", payload, out);
                    processMessage(serializer.deserialize(ByteBuffer.wrap(out.toByteArray())));
                }
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        }
    }

    private List<In> lookup(Peer... peers) {
        return WitnessAddressLookup.lookup(receipt, Arrays.asList(peers), blocks, txs);
    }

    @Test public void sameNativeSenderForLegacyAndNestedReceipts() throws Exception {
        Tx ordinary = new Tx(hexStringToByteArray(FULL.replace(P2SH, P2PKH)));
        assertEquals(SENDER, ordinary.getFromAddress());
        assertTrue(ordinary.getOuts().get(0).getOutAddress().startsWith("1"));
        assertTrue(receipt.getOuts().get(0).getOutAddress().startsWith("3"));
        assertNull(receipt.getFromAddress());
        TestPeer peer = new TestPeer(true);
        List<In> result = lookup(peer);
        assertEquals(1, result.size());
        assertEquals(1, writes.size());
        assertArrayEquals(receipt.getTxHash(), writes.get(0).getTxHash());
        receipt.getIns().get(0).setPrevOutScript(result.get(0).getPrevOutScript());
        assertEquals(SENDER, receipt.getFromAddress());
        assertEquals(Collections.singletonList(SENDER), receipt.getInAddresses());
        assertTrue(lookup(peer).isEmpty());
        assertEquals(1, peer.requests);
        assertFalse(peer.hasPendingBlockRequests());
        Tx reopened = new Tx(hexStringToByteArray(STRIPPED));
        reopened.getIns().get(0).setInSignature(writes.get(0).getInSignature());
        assertEquals(SENDER, reopened.getFromAddress());
        assertEquals(HEIGHT, receipt.getBlockNo());
        assertEquals(15000, receipt.getOuts().get(0).getOutValue());
    }

    @Test public void ignoresTamperedWitnessWithSameTxid() throws Exception {
        payload[payload.length - 5] ^= 1;
        assertTrue(lookup(new TestPeer(true)).isEmpty());
        assertTrue(writes.isEmpty());
    }

    @Test public void ignoresInvalidTxMerkleRoot() throws Exception {
        payload[payload.length - 4] ^= 1;
        assertTrue(lookup(new TestPeer(true)).isEmpty());
        assertTrue(writes.isEmpty());
    }

    @Test public void ignoresReorgAndMismatchedOutpoint() throws Exception {
        reorg = true;
        TestPeer peer = new TestPeer(true);
        assertTrue(lookup(peer).isEmpty());
        reorg = false;
        receipt.getIns().get(0).setPrevOutSn(1);
        assertTrue(lookup(peer).isEmpty());
        assertTrue(writes.isEmpty());
    }

    @Test public void skipsPendingAndUnavailablePeers() throws Exception {
        TestPeer noWitness = new TestPeer(false);
        TestPeer missing = new TestPeer(true);
        TestPeer available = new TestPeer(true);
        missing.unavailable = true;
        receipt.setBlockNo(Tx.TX_UNCONFIRMED);
        assertTrue(lookup(available).isEmpty());
        assertEquals(0, available.requests);
        receipt.setBlockNo(HEIGHT);
        assertEquals(1, lookup(noWitness, missing, available).size());
        assertEquals(0, noWitness.requests);
        assertEquals(1, missing.requests);
        assertEquals(1, available.requests);
        assertEquals(1, writes.size());
    }

    @Test(timeout = 3000) public void disconnectReleasesLookupWithoutBlockingSync() throws Exception {
        TestPeer disconnected = new TestPeer(true);
        disconnected.drop = true;
        TestPeer available = new TestPeer(true);
        assertEquals(1, lookup(disconnected, available).size());
        assertFalse(disconnected.hasPendingBlockRequests());
        assertEquals(1, available.requests);
    }

    @Test public void blockOverOneMegabyteWithLargeWitnessUsesBlockWeight() {
        byte[] data = new byte[1 << 20];
        String wire = "020000000001" + BODY + "01fe00001000" + bytesToHexString(data) + "00000000";
        Block block = new Block(witnessBlock(wire));
        assertTrue(block.getMessageSize() > Block.MAX_BLOCK_SIZE);
        block.verifyWitnessCommitment();
        assertArrayEquals(receipt.getTxHash(), block.getTransactions().get(1).getTxHash());
        assertNull(block.getTransactions().get(1).getFromAddress());
    }

    @Test public void unknownInputDoesNotHideIdentifiedSender() {
        Tx full = new Tx(hexStringToByteArray(FULL));
        receipt.getIns().add(full.getIns().get(0));
        assertEquals(Collections.singletonList(SENDER), receipt.getInAddresses());
        assertTrue(AbstractHD.PathType.EXTERNAL_BIP49_PATH.isExternal());
        assertTrue(AbstractHD.PathType.EXTERNAL_ROOT_PATH.isExternal());
        assertFalse(AbstractHD.PathType.INTERNAL_BIP49_PATH.isExternal());
        assertFalse(AbstractHD.PathType.INTERNAL_ROOT_PATH.isExternal());
    }
}
