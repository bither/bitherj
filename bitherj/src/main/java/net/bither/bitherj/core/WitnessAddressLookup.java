package net.bither.bitherj.core;

import net.bither.bitherj.db.IBlockProvider;
import net.bither.bitherj.db.ITxProvider;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.message.BlockMessage;
import net.bither.bitherj.utils.Utils;

import java.nio.channels.NotYetConnectedException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

/** Recovers native P2WPKH input programs omitted from filtered block responses. */
final class WitnessAddressLookup {
    private WitnessAddressLookup() {}

    static List<In> lookup(Tx receipt, List<Peer> peers, IBlockProvider blocks, ITxProvider txs) {
        int height = receipt.getBlockNo();
        if (height <= 0 || height == Tx.TX_UNCONFIRMED || receipt.isCoinBase()) return Collections.emptyList();
        List<In> missing = new ArrayList<>();
        for (In in : receipt.getIns()) {
            if ((in.getInSignature() == null || in.getInSignature().length == 0)
                    && Utils.isEmpty(in.getFromAddress())) missing.add(in);
        }
        if (missing.isEmpty()) return Collections.emptyList();

        Block header = blocks.getMainChainBlockByHeight(height);
        if (header == null || !header.isMain() || header.getBlockNo() != height
                || !Arrays.equals(header.calculateHash(), header.getBlockHash())) return Collections.emptyList();
        byte[] hash = header.getBlockHash();
        for (Peer peer : peers) {
            try {
                BlockMessage response = peer.requestWitnessBlock(hash);
                if (response == null) continue;
                Block block = response.getBlock();
                if (!Arrays.equals(hash, block.getBlockHash())) continue;
                block.verifyWitnessCommitment();
                // A chain reorganisation may have completed during the download.
                Block current = blocks.getMainChainBlock(hash);
                if (current == null || !current.isMain() || current.getBlockNo() != height) return Collections.emptyList();
                for (Tx full : block.getTransactions()) {
                    if (!Arrays.equals(receipt.getTxHash(), full.getTxHash())) continue;
                    List<In> found = matchingInputs(missing, full);
                    // Use the same empty-only storage as native inputs learned from the mempool.
                    if (!found.isEmpty()) txs.completeInSignature(found);
                    return found;
                }
                return Collections.emptyList();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (TimeoutException | VerificationException e) {
                break;
            } catch (CancellationException | ExecutionException | NotYetConnectedException e) {
                // This peer disconnected or lacks the block. Try another connected peer.
            }
        }
        return Collections.emptyList();
    }

    private static List<In> matchingInputs(List<In> missing, Tx full) {
        List<In> found = new ArrayList<>();
        for (In saved : missing) {
            int index = saved.getInSn();
            if (index < 0 || index >= full.getIns().size()) continue;
            In input = full.getIns().get(index);
            if (input.getPrevOutScript() != null && saved.getPrevOutSn() == input.getPrevOutSn()
                    && Arrays.equals(saved.getPrevTxHash(), input.getPrevTxHash())) {
                found.add(input);
            }
        }
        return found;
    }
}
