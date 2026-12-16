package net.bither.bitherj.core;

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.message.BitcoinSerializer;
import net.bither.bitherj.message.FeeFilterMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.VersionAck;
import net.bither.bitherj.message.VersionMessage;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

public class MempoolPeerTest {
    private static FeeFilterMessage fee(long satPerKvB) throws Exception {
        byte[] payload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(satPerKvB).array();
        BitcoinSerializer serializer = new BitcoinSerializer();
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        serializer.serialize("feefilter", payload, wire);
        FeeFilterMessage message = (FeeFilterMessage) serializer.deserialize(ByteBuffer.wrap(wire.toByteArray()));
        assertArrayEquals(payload, message.bitcoinSerialize());
        return message;
    }

    private static class TestPeer extends Peer {
        final List<Message> sent = new ArrayList<Message>();
        int headerChecks;

        TestPeer(int id, boolean probe) throws Exception {
            super(InetAddress.getByAddress(new byte[]{127, 0, 0, (byte) id}));
            state = State.Connecting;
            setRelayProbe(probe);
        }

        void handshake(int services) throws Exception {
            VersionMessage version = new VersionMessage(100, true);
            version.localServices = services;
            processMessage(version);
        }

        @Override public void sendMessage(Message m) { sent.add(m); }
        @Override void requestHeaderCheck() { headerChecks++; }
        @Override public void disconnect() { state = State.Disconnected; }
    }

    @Test
    public void feeFilterIsLittleEndianAndDoesNotRaiseTheMinimumProtocol() throws Exception {
        assertTrue(new VersionMessage(0, false).clientVersion >= FeeFilterMessage.MIN_PROTOCOL_VERSION);
        assertEquals(70001, BitherjSettings.MIN_PROTO_VERSION);
        assertEquals(100, fee(100).getFeeRate());
        assertEquals(1000, fee(1000).getFeeRate());
        assertEquals(0, fee(0).getFeeRate());
    }

    @Test(expected = ProtocolException.class)
    public void rejectTruncatedRate() throws Exception {
        new FeeFilterMessage(new byte[7]);
    }

    @Test(expected = ProtocolException.class)
    public void rejectNegativeRate() throws Exception {
        fee(-1);
    }

    @Test
    public void onlyLookForAnotherRelayWhenAllPeersAdvertiseHighRates() throws Exception {
        List<Peer> peers = new ArrayList<Peer>();
        for (int i = 1; i <= 6; i++) {
            TestPeer p = new TestPeer(i, false);
            p.handshake(VersionMessage.NODE_BLOOM);
            p.processMessage(new VersionAck());
            assertEquals(1, p.headerChecks);
            if (i != 6) p.processMessage(fee(1000));
            p.state = Peer.State.Connected;
            peers.add(p);
        }
        Peer target = peers.get(0), downloading = peers.get(1), last = peers.get(5);
        assertNull(PeerManager.relayStandby(peers, target, downloading));
        last.state = Peer.State.Connecting;
        last.processMessage(fee(1000));
        assertNull(PeerManager.relayStandby(peers, target, downloading));
        last.state = Peer.State.Connected;
        Peer standby = PeerManager.relayStandby(peers, target, downloading);
        assertNotNull(standby);
        assertNotSame(target, standby);
        assertNotSame(downloading, standby);
        for (int i = 2; i < 6; i++) peers.get(i).needsHeaderRefresh = true;
        assertNull(PeerManager.relayStandby(peers, target, downloading));
        for (int i = 2; i < 6; i++) peers.get(i).needsHeaderRefresh = false;
        last.processMessage(fee(100));
        assertNull(PeerManager.relayStandby(peers, target, downloading));
    }

    @Test
    public void lowFeeProbeRequiresHeadersBeforeReceivingWalletFilter() throws Exception {
        TestPeer p = new TestPeer(1, true);
        p.handshake(VersionMessage.NODE_BLOOM);
        p.processMessage(new VersionAck());
        assertEquals(0, p.headerChecks);
        assertEquals(2, p.sent.size());
        BloomFilter empty = (BloomFilter) p.sent.get(1);
        assertFalse(empty.contains(new byte[20]));
        p.processMessage(fee(100));
        assertEquals(1, p.headerChecks);
        assertEquals(2, p.sent.size());
        assertEquals(Peer.State.Connecting, p.state);
    }

    @Test
    public void publicPeerWithoutBloomIsRejectedBeforeHeaderSync() throws Exception {
        TestPeer noBloom = new TestPeer(1, false);
        noBloom.handshake(VersionMessage.NODE_NETWORK | VersionMessage.NODE_WITNESS);
        assertEquals(Peer.State.Disconnected, noBloom.state);
        assertTrue(noBloom.sent.isEmpty());
        TestPeer custom = new TestPeer(2, false);
        custom.setCustomPeer();
        custom.handshake(VersionMessage.NODE_NETWORK | VersionMessage.NODE_WITNESS);
        assertEquals(Peer.State.Connecting, custom.state);
        assertTrue(custom.sent.get(0) instanceof VersionAck);
    }

    @Test
    public void unsuitableProbesNeverGetWalletData() throws Exception {
        TestPeer expensive = new TestPeer(1, true);
        expensive.handshake(VersionMessage.NODE_BLOOM);
        expensive.processMessage(fee(1000));
        expensive.processMessage(new VersionAck());
        assertEquals(Peer.State.Disconnected, expensive.state);
        assertEquals(0, expensive.headerChecks);
        assertEquals(1, expensive.sent.size());
        TestPeer noBloom = new TestPeer(2, true);
        noBloom.handshake(VersionMessage.NODE_NETWORK);
        assertEquals(Peer.State.Disconnected, noBloom.state);
        assertTrue(noBloom.sent.isEmpty());
    }
}
