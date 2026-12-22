package net.bither.bitherj.net;

import net.bither.bitherj.core.Peer;

import org.junit.Test;

import java.net.InetAddress;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertTrue;

public class PeerSocketHandlerTest {
    @Test public void closeReleasesSocketLockBeforePeerCallback() throws Exception {
        Peer peer = new Peer(InetAddress.getLoopbackAddress());
        peer.state = Peer.State.Connected;
        CountDownLatch closing = new CountDownLatch(1);
        CountDownLatch written = new CountDownLatch(1);
        peer.setWriteTarget(new MessageWriteTarget() {
            @Override public void writeBytes(byte[] message) { written.countDown(); }

            @Override public void closeConnection() {
                closing.countDown();
                // Model connectionClosed() waiting for the sender's Peer monitor, with a deadline.
                try {
                    assertTrue("Socket lock blocked the header sender", written.await(3, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
            }
        });

        ExecutorService closer = Executors.newSingleThreadExecutor();
        try {
            Future<?> close;
            synchronized (peer) {
                close = closer.submit(peer::close);
                assertTrue(closing.await(3, TimeUnit.SECONDS));
                peer.sendGetHeadersMessage(Collections.singletonList(new byte[32]), null);
            }
            close.get(3, TimeUnit.SECONDS);
        } finally {
            closer.shutdownNow();
        }
    }
}
