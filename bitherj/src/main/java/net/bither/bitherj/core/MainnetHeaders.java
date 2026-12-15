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

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.db.IBlockProvider;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.utils.Utils;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

final class MainnetHeaders {
    // BTC mainnet difficulty period beginning 2026-11-27 (hashes in wire order).
    static final int CHECKPOINT_HEIGHT = 977760;
    private static final byte[] HEADER_CHECKPOINT_HASH = Utils.reverseBytes(Utils.hexStringToByteArray(
            "0000000000000000000141189eb49e8b217f8e8dc9871358c4661d9f13f345cc"));
    static final byte[] CHECKPOINT_PARENT = Utils.reverseBytes(Utils.hexStringToByteArray(
            "000000000000000000014c898e899640328b6cfc5df246cda690e84cedb3ddbf"));
    private static final BigInteger TWO_TO_256 = BigInteger.ONE.shiftLeft(256);

    private static final int INTERVAL = BitherjSettings.BLOCK_DIFFICULTY_INTERVAL;

    // All headers in a difficulty period share the same work per block.
    private static final class Period {
        final long bits;
        final int startTime;
        final BigInteger before, perBlock;

        Period(Block header, BigInteger before) {
            this.bits = header.getBlockBits();
            this.startTime = header.getBlockTime();
            this.before = before;
            this.perBlock = blockWork(header);
        }
    }

    private static final class Entry {
        final byte[] hash;
        final int time;
        final Period period;

        Entry(Block header, Period period) {
            this.hash = header.getBlockHash().clone();
            this.time = header.getBlockTime();
            this.period = period;
        }
    }

    private final List<Entry> headers = new ArrayList<Entry>();
    private int firstHeight = CHECKPOINT_HEIGHT;
    private Block tip;
    private BigInteger work = BigInteger.ZERO;

    static Block checkpoint() {
        Block block = new Block(Utils.hexStringToByteArray(
                "0040bf31bfddb3ed4ce890a6cd46f25dfc6c8b324096898e894c01000000000000000000" +
                "a65c6dc9d964e093e833374e7905849eef42f34000bc039f960f9e2d8c4d5edc6012096ba3f00117c42a2697"));
        new MainnetHeaders().append(block);
        return block;
    }

    Block tip() {
        return tip;
    }

    boolean followsTip(Block header) {
        return Arrays.equals(header.getBlockPrev(), tip == null ? CHECKPOINT_PARENT : tip.getBlockHash());
    }

    synchronized void append(Block header) {
        header.verifyHeader();
        int height = firstHeight + headers.size();
        Period period = null;
        if (tip == null) {
            if (height == CHECKPOINT_HEIGHT && (!followsTip(header)
                    || !Arrays.equals(header.getBlockHash(), HEADER_CHECKPOINT_HASH))) {
                throw new VerificationException("Invalid mainnet checkpoint");
            }
        } else {
            if (!followsTip(header)) throw new VerificationException("Non-contiguous mainnet headers");
            period = headers.get(headers.size() - 1).period;
            header.verifyDifficultyFromPreviousBlock(tip, period.startTime);
        }
        if (period == null || height % INTERVAL == 0) period = new Period(header, work);
        header.setBlockNo(height);
        work = work.add(period.perBlock);
        headers.add(new Entry(header, period));
        tip = header;
    }

    int compareWork(MainnetHeaders other) {
        return work.compareTo(other.work);
    }

    boolean matches(byte[] hash, int height) {
        if (height == CHECKPOINT_HEIGHT - 1) return Arrays.equals(hash, CHECKPOINT_PARENT);
        if (height < CHECKPOINT_HEIGHT || height >= firstHeight + headers.size()) return true;
        return height >= firstHeight && Arrays.equals(hash, headers.get(height - firstHeight).hash);
    }

    // Use the same locator ladder as a wallet download, but always replay the tip.
    synchronized List<byte[]> locators() {
        return locatorsFrom(headers.size() - 2);
    }

    synchronized List<byte[]> retryLocators(long peerHeight) {
        // A lagging peer may have matched its own tip. Replay at least that header.
        return locatorsFrom((int) Math.min(headers.size() - 3L, peerHeight - firstHeight - 1));
    }

    private List<byte[]> locatorsFrom(int start) {
        List<byte[]> result = new ArrayList<byte[]>();
        int step = 1;
        for (int i = start; i >= 0; i -= step) {
            result.add(headers.get(i).hash);
            if (result.size() >= 10) step *= 2;
        }
        result.add(CHECKPOINT_PARENT);
        return result;
    }

    synchronized MainnetHeaders prefix(byte[] parent, List<byte[]> offered) {
        MainnetHeaders copy = new MainnetHeaders();
        if (Arrays.equals(parent, CHECKPOINT_PARENT)) return copy;
        boolean requested = false;
        for (byte[] locator : offered) {
            if (Arrays.equals(locator, parent)) {
                requested = true;
                break;
            }
        }
        if (!requested) return null;
        for (int i = headers.size() - 1; i >= 0; i--) {
            Entry entry = headers.get(i);
            if (!Arrays.equals(entry.hash, parent)) continue;
            copy.firstHeight = firstHeight;
            copy.headers.addAll(headers.subList(0, i + 1));
            copy.work = workAt(i);
            copy.tip = new Block();
            copy.tip.setBlockNo(firstHeight + i);
            copy.tip.setBlockHash(entry.hash);
            copy.tip.setBlockBits(entry.period.bits);
            copy.tip.setBlockTime(entry.time);
            return copy;
        }
        return null;
    }

    // Only seal a wallet block covered by this proof. The tip hash commits to the
    // SQLite suffix, including the start of the previous difficulty period.
    private static final int RECORD_SIZE = 4 + 32 + 32;
    private static int startHeight(int height) {
        return Math.max(CHECKPOINT_HEIGHT, height - height % INTERVAL - INTERVAL);
    }

    byte[] resumeRecord(Block local) {
        if (local == null || !local.isMain() || local.getBlockNo() < firstHeight || local.getBlockNo() > tip.getBlockNo()
                || !matches(local.getBlockHash(), local.getBlockNo())) return null;
        int start = startHeight(local.getBlockNo());
        if (start < firstHeight) return null;
        byte[] cumulative = workAt(start - firstHeight).toByteArray();
        if (cumulative.length > 32) return null;
        ByteBuffer record = ByteBuffer.allocate(RECORD_SIZE + 32);
        record.putInt(local.getBlockNo()).put(local.getBlockHash());
        record.position(RECORD_SIZE - cumulative.length);
        record.put(cumulative);
        record.put(Utils.doubleDigest(record.array(), 0, RECORD_SIZE));
        return record.array();
    }

    static MainnetHeaders restore(byte[] record, IBlockProvider db) {
        if (record == null || record.length != RECORD_SIZE + 32 ||
                !Arrays.equals(Utils.doubleDigest(record, 0, RECORD_SIZE),
                        Arrays.copyOfRange(record, RECORD_SIZE, record.length))) return null;
        ByteBuffer data = ByteBuffer.wrap(record);
        int height = data.getInt();
        byte[] hash = new byte[32], anchorWork = new byte[32];
        data.get(hash).get(anchorWork);
        Block local = db.getLastBlock();
        if (height < CHECKPOINT_HEIGHT || local == null || height != local.getBlockNo()
                || !Arrays.equals(hash, local.getBlockHash())) return null;
        MainnetHeaders proof = new MainnetHeaders();
        proof.firstHeight = startHeight(height);
        List<Block> blocks = db.getBlocksFrom(proof.firstHeight - 1);
        for (int i = blocks.size() - 1; i >= 0; i--) {
            Block block = blocks.get(i);
            if (!block.isMain()) continue;
            if (block.getBlockNo() != proof.firstHeight + proof.headers.size()
                    || !Arrays.equals(block.calculateHash(), block.getBlockHash())) return null;
            if (proof.tip == null) {
                proof.work = new BigInteger(1, anchorWork).subtract(blockWork(block));
                if (proof.work.signum() < 0 || (proof.firstHeight == CHECKPOINT_HEIGHT && proof.work.signum() != 0)) return null;
            }
            proof.append(block);
        }
        return proof.tip != null && proof.tip.getBlockNo() == height &&
                Arrays.equals(hash, proof.tip.getBlockHash()) ? proof : null;
    }

    static boolean isCheckpoint(Block block) {
        return block.getBlockNo() == CHECKPOINT_HEIGHT && Arrays.equals(block.getBlockHash(), HEADER_CHECKPOINT_HASH);
    }

    static boolean isCheckpoint(Block block, Block previous) {
        return previous.getBlockNo() == CHECKPOINT_HEIGHT - 1
                && Arrays.equals(previous.getBlockHash(), CHECKPOINT_PARENT)
                && Arrays.equals(block.getBlockHash(), HEADER_CHECKPOINT_HASH);
    }

    // Return the local height for a common chain or the common ancestor of a stronger fork.
    // A negative result leaves the current wallet chain in place.
    int syncStartHeight(Block localTip, IBlockProvider blocks) {
        int localHeight = localTip.getBlockNo();
        if (localHeight < CHECKPOINT_HEIGHT) return localHeight;
        int overlap = Math.min(localHeight, tip.getBlockNo());
        BigInteger localWork = BigInteger.ZERO;
        Block cursor = localTip;
        while (cursor != null && cursor.getBlockNo() >= CHECKPOINT_HEIGHT - 1
                && localHeight - cursor.getBlockNo() < BitherjSettings.BLOCK_DIFFICULTY_INTERVAL) {
            int height = cursor.getBlockNo();
            if (height <= overlap && matches(cursor.getBlockHash(), height)) {
                if (height == overlap) return localHeight;
                return workAfter(height).compareTo(localWork) > 0 ? height : -1;
            }
            if (height == CHECKPOINT_HEIGHT - 1) return -1;
            localWork = localWork.add(blockWork(cursor));
            cursor = blocks.getMainChainBlock(cursor.getBlockPrev());
        }
        return -1;
    }

    private BigInteger workAt(int index) {
        Period period = headers.get(index).period;
        return period.before.add(period.perBlock.multiply(BigInteger.valueOf(index % INTERVAL + 1)));
    }

    private BigInteger workAfter(int height) {
        return height < firstHeight ? work : work.subtract(workAt(height - firstHeight));
    }

    private static BigInteger blockWork(Block block) {
        return TWO_TO_256.divide(block.getDifficultyTargetAsInteger().add(BigInteger.ONE));
    }
}
