package net.bither.bitherj.core;

import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.message.BitcoinSerializer;
import net.bither.bitherj.message.GetDataMessage;
import net.bither.bitherj.message.InventoryMessage;
import net.bither.bitherj.message.MemoryPoolMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.NotFoundMessage;
import net.bither.bitherj.message.VersionMessage;
import net.bither.bitherj.script.Script;
import net.bither.bitherj.utils.InventoryItem;
import net.bither.bitherj.utils.Sha256Hash;
import net.bither.bitherj.utils.Utils;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.*;

public class SegwitReceiveTest {
    private static final String PUB = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    private static final String P2SH = "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN";
    private static final String SCRIPT = "a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487";
    private static final String HASH = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    @Test
    public void incomingOutputsAtTheSendMinimumAreNotDust() {
        for (String address : new String[]{P2SH, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}) {
            Tx tx = new Tx();
            tx.addOutput(546, address);
            assertFalse(tx.hasDustOut());
            tx.addOutput(545, address);
            assertTrue(tx.hasDustOut());
        }
    }

    @Test
    public void incomingWitnessTxUsesTheSameTxidAsItsStrippedBlockCopy() throws Exception {
        String body = "01" + HASH + "0000000000ffffffff" +
                "01" + "1027000000000000" + "17" + SCRIPT;
        String lockTime = "11000000";
        byte[] stripped = Utils.hexStringToByteArray("02000000" + body + lockTime);
        Tx blockTx = new Tx(stripped);
        assertEquals(P2SH, blockTx.getOuts().get(0).getOutAddress());
        assertFalse(blockTx.isSegwitTx());
        for (String witness : new String[]{"01020102", "0201ff21" + PUB, "030001aa01bb"}) {
            byte[] wire = Utils.hexStringToByteArray("020000000001" + body + witness + lockTime);
            BitcoinSerializer serializer = new BitcoinSerializer();
            ByteArrayOutputStream envelope = new ByteArrayOutputStream();
            serializer.serialize("tx", wire, envelope);
            Tx pending = (Tx) serializer.deserialize(ByteBuffer.wrap(envelope.toByteArray()));
            pending.verify();
            assertTrue(pending.isSegwitTx());
            assertEquals(wire.length, pending.getMessageSize());
            assertEquals(17, pending.getTxLockTime());
            assertArrayEquals(blockTx.getTxHash(), pending.getTxHash());
            assertArrayEquals(pending.getTxHash(), pending.getOuts().get(0).getTxHash());
            assertEquals(P2SH, pending.getOuts().get(0).getOutAddress());
            assertEquals(Tx.TX_UNCONFIRMED, pending.getBlockNo());
        }
    }

    @Test
    public void mixedInputsConsumeOneWitnessStackPerInput() {
        String scriptSig = "160014" + Utils.bytesToHexString(Utils.sha256hash160(Utils.hexStringToByteArray(PUB)));
        String body = "03" + HASH + "000000000151ffffffff"
                + HASH + "0100000000ffffffff"
                + HASH + "0200000017" + scriptSig + "ffffffff"
                + "01102700000000000017" + SCRIPT;
        String witness = "00" + "01020102" + "0201ff21" + PUB;
        String lockTime = "56341200";
        byte[] stripped = Utils.hexStringToByteArray("02000000" + body + lockTime);
        byte[] wire = Utils.hexStringToByteArray("020000000001" + body + witness + lockTime);
        Tx tx = new Tx(wire);
        assertEquals(wire.length, tx.getMessageSize());
        assertEquals(0x123456, tx.getTxLockTime());
        assertArrayEquals(Utils.doubleDigest(stripped), tx.getTxHash());
        for (In in : tx.getIns()) {
            assertArrayEquals(tx.getTxHash(), in.getTxHash());
        }
        assertArrayEquals(Utils.hexStringToByteArray(scriptSig), tx.getIns().get(2).getInSignature());
        assertEquals(P2SH, tx.getOuts().get(0).getOutAddress());
    }

    @Test(expected = ProtocolException.class)
    public void truncatedWitnessCannotConsumeLockTime() {
        new Tx(Utils.hexStringToByteArray("02000000000101" + HASH + "0000000000ffffffff" +
                "01102700000000000017" + SCRIPT + "010201" + "11000000"));
    }

    private static class RecordingPeer extends Peer {
        final List<Message> messages = new ArrayList<>();
        final List<InventoryItem> requests = new ArrayList<>();

        RecordingPeer() throws Exception {
            super(InetAddress.getByName("127.0.0.1"));
            state = State.Connecting;
            VersionMessage version = new VersionMessage(2, true);
            version.localServices = VersionMessage.NODE_BLOOM | VersionMessage.NODE_WITNESS;
            processMessage(version);
            state = State.Connected;
            messages.clear();
        }

        @Override boolean canRequestBlocks() { return true; }

        @Override public void sendMessage(Message message) {
            messages.add(message);
            if (message instanceof GetDataMessage) requests.addAll(((GetDataMessage) message).getItems());
        }
    }

    @Test
    public void witnessPeerGetsAnOrdinaryTxidAnnouncement() throws Exception {
        RecordingPeer peer = new RecordingPeer();
        Tx tx = new Tx();
        tx.setTxHash(Utils.hexStringToByteArray(HASH));
        ITxProvider saved = AbstractDb.txProvider;
        try {
            AbstractDb.txProvider = (ITxProvider) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class[]{ITxProvider.class}, (proxy, method, args) -> {
                        assertEquals("getTxDetailByTxHash", method.getName());
                        assertArrayEquals(tx.getTxHash(), (byte[]) args[0]);
                        return tx;
                    });
            peer.sendInvMessageWithTxHash(new Sha256Hash(tx.getTxHash()));
            assertEquals(1, peer.messages.size());
            InventoryMessage inv = new InventoryMessage(peer.messages.get(0).bitcoinSerialize());
            assertEquals(InventoryItem.Type.Transaction, inv.getItems().get(0).type);
            assertArrayEquals(tx.getTxHash(), inv.getItems().get(0).hash);
        } finally {
            AbstractDb.txProvider = saved;
        }
    }

    @Test
    public void enablingBip49UpdatesFilterBeforeRequestingPendingTransactions() throws Exception {
        RecordingPeer peer = new RecordingPeer();
        byte[] pub = Utils.hexStringToByteArray(PUB);
        byte[] legacyHash = Utils.sha256hash160(pub);
        byte[] scriptHash = new Script(Utils.hexStringToByteArray(SCRIPT)).getPubKeyHash();
        HDAccount.HDAccountAddress address = new HDAccount.HDAccountAddress(
                pub, AbstractHD.PathType.EXTERNAL_BIP49_PATH, 0, true, 1);
        assertEquals(P2SH, address.getAddress());
        BloomFilter oldFilter = new BloomFilter(100, 0.00001, 0);
        oldFilter.insert(legacyHash);
        assertFalse(oldFilter.contains(scriptHash));
        peer.sendFilterLoadMessage(oldFilter);

        InventoryMessage inv = new InventoryMessage();
        inv.addItem(new InventoryItem(InventoryItem.Type.Transaction, Utils.hexStringToByteArray(HASH)));
        peer.processMessage(inv);
        assertEquals(1, peer.requests.size());
        peer.messages.clear();
        BloomFilter updated = new BloomFilter(oldFilter.bitcoinSerialize());
        updated.insert(Utils.getAddressHash(address.getAddress()));
        peer.refreshBloomFilterAndMempool(updated);
        assertEquals(2, peer.messages.size());
        assertSame(updated, peer.messages.get(0));
        assertTrue(peer.messages.get(1) instanceof MemoryPoolMessage);
        BloomFilter onWire = new BloomFilter(peer.messages.get(0).bitcoinSerialize());
        assertTrue(onWire.contains(scriptHash));
        assertTrue(onWire.contains(legacyHash));

        peer.processMessage(inv);
        peer.processMessage(inv);
        assertEquals(2, peer.requests.size());
        peer.state = Peer.State.Disconnected;
        peer.messages.clear();
        peer.refreshBloomFilterAndMempool(updated);
        assertTrue(peer.messages.isEmpty());
    }

    @Test
    public void witnessInventoryIsRequestedOnlyOnceUnlessNotFound() throws Exception {
        RecordingPeer peer = new RecordingPeer();
        peer.sendFilterLoadMessage(new BloomFilter(100, 0.01, 0));
        InventoryItem item = new InventoryItem(InventoryItem.Type.WitnessTransaction, Utils.hexStringToByteArray(HASH));
        InventoryMessage inv = new InventoryMessage();
        inv.addItem(item);
        peer.processMessage(inv);
        assertEquals(Collections.singletonList(item), peer.requests);
        inv.addItem(new InventoryItem(InventoryItem.Type.Transaction, item.hash));
        peer.processMessage(inv);
        assertEquals(1, peer.requests.size());
        peer.processMessage(new NotFoundMessage(Collections.singletonList(item)));
        peer.processMessage(inv);
        assertEquals(2, peer.requests.size());
    }
}
