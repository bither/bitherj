/*
 * Copyright 2014 http://Bither.net
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.bither.bitherj.core;

import net.bither.bitherj.message.GetDataMessage;
import net.bither.bitherj.message.InventoryMessage;
import net.bither.bitherj.message.Message;
import net.bither.bitherj.message.NotFoundMessage;
import net.bither.bitherj.message.VersionMessage;
import net.bither.bitherj.utils.InventoryItem;
import net.bither.bitherj.utils.Sha256Hash;
import org.junit.Test;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.*;

public class PeerManagerTest {

    @Test
    public void requestBlocksInOrderAfterStandbyPromotion() throws Exception {
        class TestPeer extends Peer {
            boolean promoted;
            final List<InventoryItem> requested = new ArrayList<InventoryItem>();

            TestPeer(InetAddress address) { super(address); }

            @Override
            boolean canRequestBlocks() { return promoted; }

            @Override
            public void sendMessage(Message message) {
                if (message instanceof GetDataMessage) requested.addAll(((GetDataMessage) message).getItems());
            }
        }
        TestPeer peer = new TestPeer(InetAddress.getByName("127.0.0.1"));
        peer.state = Peer.State.Connecting;
        peer.processMessage(new VersionMessage(2, true));
        peer.state = Peer.State.Connected;
        peer.sendFilterLoadMessage(new BloomFilter(1, 0.01, 0));

        byte[] first = Sha256Hash.create(new byte[]{1}).getBytes();
        byte[] second = Sha256Hash.create(new byte[]{2}).getBytes();
        InventoryItem tx = new InventoryItem(InventoryItem.Type.Transaction, new byte[32]);
        InventoryMessage standbyInventory = new InventoryMessage();
        standbyInventory.addItem(new InventoryItem(InventoryItem.Type.Block, second));
        standbyInventory.addItem(tx);
        peer.processMessage(standbyInventory);
        assertEquals(Collections.singletonList(tx), peer.requested);

        peer.promoted = true;
        InventoryMessage inventory = new InventoryMessage();
        inventory.addItem(new InventoryItem(InventoryItem.Type.Block, first));
        inventory.addItem(new InventoryItem(InventoryItem.Type.Block, second));
        peer.processMessage(inventory);
        InventoryItem firstRequest = new InventoryItem(InventoryItem.Type.FilteredBlock, first);
        InventoryItem secondRequest = new InventoryItem(InventoryItem.Type.FilteredBlock, second);
        assertEquals(Arrays.asList(tx, firstRequest), peer.requested);
        peer.processMessage(new NotFoundMessage(Collections.singletonList(firstRequest)));
        assertEquals(Arrays.asList(tx, firstRequest, secondRequest), peer.requested);
        peer.processMessage(new NotFoundMessage(Collections.singletonList(secondRequest)));
        assertFalse(peer.hasPendingBlockRequests());
    }

    @Test
    public void settleOnlyProcessedFilteredBlockRequests() throws Exception {
        final int[] messages = {0};
        Peer peer = new Peer(InetAddress.getByName("127.0.0.1")) {
            @Override
            public void sendMessage(Message message) {
                messages[0]++;
            }
        };
        peer.state = Peer.State.Connected;
        Block block = new Block();
        Sha256Hash hash = new Sha256Hash(new byte[32]);
        block.setBlockHash(hash.getBytes());
        peer.sendGetDataMessageWithTxHashesAndBlockHashes(null, Collections.singletonList(hash));
        peer.resolveDeferredBlock(hash);
        assertTrue(peer.hasPendingBlockRequests());

        block.setTxHashes(Collections.singletonList(new byte[32]));
        peer.deferBlockRequest(block);
        peer.resolveDeferredBlock(hash);
        assertEquals(2, messages[0]);
        assertTrue(peer.hasPendingBlockRequests());
        assertTrue(peer.deferredBlockHashes().isEmpty());

        block.setTxHashes(Collections.<byte[]>emptyList());
        peer.deferBlockRequest(block);
        assertEquals(Collections.singletonList(hash), peer.deferredBlockHashes());
        peer.resolveDeferredBlock(hash);
        assertEquals(2, messages[0]);
        assertFalse(peer.hasPendingBlockRequests());
    }

    @Test
    public void testNormal() throws InterruptedException {
        Block block = new Block(2, "00000000000000000ee9b585e0a707347d7c80f3a905f48fa32d448917335366", "4d60e37c7086096e85c11324d70112e61e74fc38a5c5153587a0271fd22b65c5", 1400928750
                , 409544770l, 4079278699l, 302400);
        BlockChain.getInstance().addSPVBlock(block);
        PeerManager.instance().start();

        while (true) {
            Thread.sleep(1000);
        }
    }
}
