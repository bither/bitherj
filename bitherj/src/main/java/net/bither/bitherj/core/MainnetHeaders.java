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

import com.google.common.collect.Interner;
import com.google.common.collect.Interners;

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
    private static final BigInteger TWO_TO_256 = BigInteger.ONE.shiftLeft(256);

    private static final int INTERVAL = BitherjSettings.BLOCK_DIFFICULTY_INTERVAL;
    private static final int HASH_SIZE = 32;
    // Peers verify independently. Only completed, immutable periods can be shared.
    private static final Interner<Period> COMPLETE_PERIODS = Interners.newWeakInterner();

    static final class Period {
        final long bits;
        final BigInteger before, perBlock;
        private final byte[] hashes = new byte[INTERVAL * HASH_SIZE];
        private final int[] times = new int[INTERVAL];

        private Period(Block header, BigInteger before) {
            this.bits = header.getBlockBits();
            this.before = before;
            this.perBlock = blockWork(header);
        }

        private Period(Period source, int count) {
            bits = source.bits;
            before = source.before;
            perBlock = source.perBlock;
            System.arraycopy(source.hashes, 0, hashes, 0, count * HASH_SIZE);
            System.arraycopy(source.times, 0, times, 0, count);
        }

        private byte[] hash(int offset) {
            return Arrays.copyOfRange(hashes, offset * HASH_SIZE, (offset + 1) * HASH_SIZE);
        }

        private boolean matches(int offset, byte[] hash) {
            if (hash == null || hash.length != HASH_SIZE) return false;
            for (int i = 0; i < HASH_SIZE; i++) {
                if (hashes[offset * HASH_SIZE + i] != hash[i]) return false;
            }
            return true;
        }

        @Override public int hashCode() {
            return 31 * before.hashCode() + Arrays.hashCode(hashes);
        }

        @Override public boolean equals(Object obj) {
            if (!(obj instanceof Period)) return false;
            Period other = (Period) obj;
            return bits == other.bits && before.equals(other.before) && perBlock.equals(other.perBlock)
                    && Arrays.equals(times, other.times) && Arrays.equals(hashes, other.hashes);
        }
    }

    private final List<Period> periods = new ArrayList<>();
    private int size;
    final int firstHeight;
    private final Block anchor;
    private final BigInteger initialWork;
    private Block tip;
    private BigInteger work;
    // Only a partial backup needs full headers until a peer proves the retained tip.
    private Block restoreTip;
    private List<Block> replay;

    MainnetHeaders(Block anchor) {
        this(anchor, BigInteger.ZERO);
    }

    private MainnetHeaders(Block anchor, BigInteger initialWork) {
        anchor.verifySpvBlock();
        this.anchor = anchor.cloneAsHeader();
        this.firstHeight = anchor.getBlockNo();
        this.initialWork = initialWork;
        this.work = initialWork;
    }

    interface PeriodSource {
        Block download(int height, byte[] expectedHash) throws Exception;
    }

    // Prefer the previous period when available, so peers can prove forks across a retarget.
    static MainnetHeaders fromWallet(IBlockProvider db, PeriodSource source) throws Exception {
        Block local = db.getLastBlock();
        if (local == null) return null;
        int current = local.getBlockNo() - local.getBlockNo() % INTERVAL;
        MainnetHeaders previous = fromStoredBlock(db.getMainChainBlockByHeight(current - INTERVAL));
        Block start = db.getMainChainBlockByHeight(current);
        MainnetHeaders period = fromStoredBlock(start);
        if (period != null && !hasGap(db, current, local.getBlockNo())) return previous != null ? previous : period;
        if (current <= 0 || local.getBlockNo() <= current) {
            if (previous != null) return previous;
            throw new VerificationException("Missing SPV difficulty period");
        }
        if (!local.isMain() || local.getBlockPrev() == null || local.getBlockPrev().length != 32 ||
                local.getBlockRoot() == null || local.getBlockRoot().length != 32 ||
                !Arrays.equals(local.calculateHash(), local.getBlockHash()))
            throw new VerificationException("Invalid restored wallet tip");
        if (previous != null) return previous.requireReplay(local);
        if (period != null) return period.requireReplay(local);

        // Only repair a boundary committed to by the wallet's own chain.
        Block child = db.getMainChainBlockByHeight(current + 1);
        if (child == null) {
            // No local parent hash to authenticate the API result yet. Do not write it.
            Block candidate = source.download(current, null);
            if (candidate == null || candidate.getBlockNo() != current) {
                throw new VerificationException("Wrong SPV difficulty period");
            }
            return new MainnetHeaders(candidate).requireReplay(local);
        }
        if (child.getBlockNo() != current + 1 || child.getBlockPrev() == null || child.getBlockPrev().length != 32)
            throw new VerificationException("Invalid successor of SPV difficulty period");
        Block recovered = source.download(current, child.getBlockPrev());
        if (recovered == null || recovered.getBlockNo() != current ||
                !Arrays.equals(recovered.getBlockHash(), child.getBlockPrev())) {
            throw new VerificationException("SPV block does not match wallet history");
        }
        MainnetHeaders proof = new MainnetHeaders(recovered);
        proof.append(recovered);
        List<Block> suffix = db.getBlocksFrom(current);
        for (int i = suffix.size() - 1; i >= 0; i--) {
            Block block = suffix.get(i);
            if (!block.isMain()) continue;
            if (block.getBlockNo() > proof.tip.getBlockNo() + 1)
                return new MainnetHeaders(recovered).requireReplay(local);
            if (block.getBlockNo() != proof.tip.getBlockNo() + 1 ||
                    !Arrays.equals(block.calculateHash(), block.getBlockHash())) {
                throw new VerificationException("Invalid wallet header after SPV block");
            }
            proof.append(block);
        }
        if (proof.tip.getBlockNo() != local.getBlockNo() ||
                !Arrays.equals(proof.tip.getBlockHash(), local.getBlockHash())) {
            throw new VerificationException("SPV recovery did not reach the wallet tip");
        }
        return saveBoundary(db, start, recovered);
    }

    // A valid boundary can survive a partial backup even when a later parent is missing.
    private static boolean hasGap(IBlockProvider db, int start, int height) {
        if (height <= start + 1) return false;
        for (Block block : db.getBlocksFrom(start)) {
            if (!block.isMain()) continue;
            if (block.getBlockNo() != height) return true;
            height--;
        }
        return height != start;
    }

    private static MainnetHeaders saveBoundary(IBlockProvider db, Block start, Block recovered) {
        recovered.setMain(true);
        if (start == null) db.addBlock(recovered);
        else db.repairMainChainBlock(start, recovered);
        Block saved = db.getMainChainBlockByHeight(recovered.getBlockNo());
        if (saved == null || !Arrays.equals(saved.getBlockHash(), recovered.getBlockHash())) {
            throw new VerificationException("Could not store recovered SPV block");
        }
        return new MainnetHeaders(saved);
    }

    private static MainnetHeaders fromStoredBlock(Block block) {
        if (block == null) return null;
        try {
            return new MainnetHeaders(block);
        } catch (VerificationException invalid) {
            return null;
        }
    }

    MainnetHeaders restart() {
        MainnetHeaders copy = new MainnetHeaders(anchor, initialWork);
        return restoreTip == null ? copy : copy.requireReplay(restoreTip);
    }

    private MainnetHeaders requireReplay(Block local) {
        restoreTip = local.cloneAsHeader();
        replay = new ArrayList<>();
        return this;
    }

    boolean needsReplay() {
        return restoreTip != null;
    }

    private boolean unchangedTip(Block local) {
        return local != null && local.isMain() && local.getBlockNo() == restoreTip.getBlockNo()
                && Arrays.equals(local.getBlockHash(), restoreTip.getBlockHash())
                && Arrays.equals(local.calculateHash(), restoreTip.getBlockHash());
    }

    MainnetHeaders retryReplay(Block candidate, IBlockProvider db) {
        if (candidate == null || candidate.getBlockNo() != firstHeight || !unchangedTip(db.getLastBlock()))
            throw new VerificationException("SPV recovery no longer matches the wallet");
        return new MainnetHeaders(candidate).requireReplay(restoreTip);
    }

    boolean missingRestoreTip(long advertised) {
        return needsReplay() && advertised >= restoreTip.getBlockNo()
                && (tip == null || tip.getBlockNo() < restoreTip.getBlockNo());
    }

    // Called on the peer manager queue before the peer can be used for sync or sending.
    void saveReplay(IBlockProvider db) {
        int height = restoreTip.getBlockNo();
        int start = height - height % INTERVAL;
        if (tip == null || tip.getBlockNo() < height || !unchangedTip(db.getLastBlock()) ||
                !matches(restoreTip.getBlockHash(), height) || replay.size() != height - start)
            throw new VerificationException("Peer did not prove the unchanged wallet tip");
        Block boundary = db.getMainChainBlockByHeight(start);
        boolean hasBoundary = fromStoredBlock(boundary) != null;
        if (hasBoundary && !matches(boundary.getBlockHash(), start))
            throw new VerificationException("Wallet boundary changed during recovery");
        boolean[] present = new boolean[height - start + 1];
        for (Block stored : db.getBlocksFrom(start)) {
            if (!stored.isMain()) continue;
            if (stored.getBlockNo() <= start || stored.getBlockNo() > height
                    || !matches(stored.getBlockHash(), stored.getBlockNo())
                    || !Arrays.equals(stored.calculateHash(), stored.getBlockHash()))
                throw new VerificationException("Peer conflicts with wallet history");
            present[stored.getBlockNo() - start] = true;
        }
        // Fill the gap from the tip down. An interrupted repair can retry until the boundary is present.
        for (int i = replay.size() - 1; i > 0; i--) {
            if (present[i]) continue;
            Block block = replay.get(i);
            block.setMain(true);
            db.addBlock(block);
            Block stored = db.getMainChainBlockByHeight(start + i);
            if (stored == null || !matches(stored.getBlockHash(), start + i))
                throw new VerificationException("Could not store restored wallet header");
        }
        if (!hasBoundary) saveBoundary(db, boundary, replay.get(0));
        replay = null;
        restoreTip = null;
    }

    byte[] anchorParent() {
        return anchor.getBlockPrev();
    }

    Block anchor() {
        return anchor;
    }

    // A version message is only a hint for a separate API and peer check.
    int suggestedHeight(long advertised, boolean empty) {
        if (tip == null || advertised <= 0 || advertised >= Integer.MAX_VALUE) return 0;
        long delta = advertised - tip.getBlockNo();
        if (delta == 0 || (delta > 0 && !empty)) return 0;
        if (delta > 0 && delta % INTERVAL != 0) return firstHeight;
        long height = (firstHeight + delta + INTERVAL / 2) / INTERVAL * INTERVAL;
        return height > 0 && height < Integer.MAX_VALUE && height != firstHeight ? (int) height : 0;
    }

    Block tip() {
        return tip;
    }

    boolean followsTip(Block header) {
        return Arrays.equals(header.getBlockPrev(), tip == null ? anchorParent() : tip.getBlockHash());
    }

    Period periodAt(int index) {
        return periods.get(index / INTERVAL);
    }

    synchronized void append(Block header) {
        header.verifyHeader();
        if (header.getBlockHash().length != HASH_SIZE)
            throw new VerificationException("Invalid mainnet header hash");
        if (size >= Integer.MAX_VALUE - firstHeight)
            throw new VerificationException("Invalid mainnet header height");
        int height = firstHeight + size;
        if (needsReplay()) {
            boolean atTip = height == restoreTip.getBlockNo();
            if (atTip != Arrays.equals(header.getBlockHash(), restoreTip.getBlockHash()))
                throw new VerificationException("Peer replay disagrees with the wallet tip or its height");
        }
        if (tip == null) {
            if (!followsTip(header) || !Arrays.equals(header.getBlockHash(), anchor.getBlockHash())) {
                throw new VerificationException("Peer did not replay the wallet's SPV block");
            }
        } else {
            if (!followsTip(header)) throw new VerificationException("Non-contiguous mainnet headers");
            header.verifyDifficultyFromPreviousBlock(tip, periodAt(size - 1).times[0]);
        }
        header.setBlockNo(height);
        if (restoreTip != null && height >= restoreTip.getBlockNo() - restoreTip.getBlockNo() % INTERVAL &&
                height < restoreTip.getBlockNo()) replay.add(header.cloneAsHeader());

        int offset = size % INTERVAL;
        if (offset == 0) periods.add(new Period(header, work));
        Period period = periodAt(size);
        System.arraycopy(header.getBlockHash(), 0, period.hashes, offset * HASH_SIZE, HASH_SIZE);
        period.times[offset] = header.getBlockTime();
        if (offset == INTERVAL - 1) periods.set(size / INTERVAL, COMPLETE_PERIODS.intern(period));
        work = work.add(period.perBlock);
        size++;
        tip = header;
    }

    int compareWork(MainnetHeaders other) {
        return work.compareTo(other.work);
    }

    boolean matches(byte[] hash, int height) {
        if (height == firstHeight - 1) return Arrays.equals(hash, anchorParent());
        if (height < firstHeight || height >= firstHeight + size) return true;
        int index = height - firstHeight;
        return periodAt(index).matches(index % INTERVAL, hash);
    }

    // Use the same locator ladder as a wallet download, but always replay the tip.
    synchronized List<byte[]> locators() {
        return locatorsFrom(size - 2);
    }

    synchronized List<byte[]> retryLocators(long peerHeight) {
        // A lagging peer may have matched its own tip. Replay at least that header.
        return locatorsFrom((int) Math.min(size - 3L, peerHeight - firstHeight - 1));
    }

    private List<byte[]> locatorsFrom(int start) {
        List<byte[]> result = new ArrayList<byte[]>();
        int step = 1;
        for (int i = start; i >= 0; i -= step) {
            result.add(periodAt(i).hash(i % INTERVAL));
            if (result.size() >= 10) step *= 2;
        }
        result.add(anchorParent());
        return result;
    }

    synchronized MainnetHeaders prefix(byte[] parent, List<byte[]> offered) {
        boolean requested = false;
        for (byte[] locator : offered) {
            if (Arrays.equals(locator, parent)) {
                requested = true;
                break;
            }
        }
        if (!requested) return null;
        MainnetHeaders copy = restart();
        if (Arrays.equals(parent, anchorParent())) return copy;
        for (int i = size - 1; i >= 0; i--) {
            Period period = periodAt(i);
            int offset = i % INTERVAL;
            if (!period.matches(offset, parent)) continue;
            copy.size = i + 1;
            copy.periods.addAll(periods.subList(0, copy.size / INTERVAL));
            // A fork inside a period must have its own writable suffix.
            int partial = copy.size % INTERVAL;
            if (partial != 0) copy.periods.add(new Period(period, partial));
            copy.work = workAt(i);
            copy.tip = new Block();
            copy.tip.setBlockNo(firstHeight + i);
            copy.tip.setBlockHash(period.hash(offset));
            copy.tip.setBlockBits(period.bits);
            copy.tip.setBlockTime(period.times[offset]);
            return copy;
        }
        return null;
    }

    // Only seal a wallet block covered by this proof. The tip hash commits to the
    // SQLite suffix, including the start of the previous difficulty period.
    private static final int RECORD_SIZE = 4 + 32 + 32;

    byte[] resumeRecord(Block local) {
        if (tip == null || local == null || !local.isMain() || local.getBlockNo() < firstHeight || local.getBlockNo() > tip.getBlockNo()
                || !matches(local.getBlockHash(), local.getBlockNo())) return null;
        int height = local.getBlockNo();
        int start = Math.max(firstHeight, height - height % INTERVAL - INTERVAL);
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
        if (local == null || height != local.getBlockNo()
                || !Arrays.equals(hash, local.getBlockHash())) return null;
        MainnetHeaders proof = null;
        int previous = height - height % INTERVAL - INTERVAL;
        List<Block> blocks = db.getBlocksFrom(previous - 1);
        for (int i = blocks.size() - 1; i >= 0; i--) {
            Block block = blocks.get(i);
            if (!block.isMain()) continue;
            if (!Arrays.equals(block.calculateHash(), block.getBlockHash())) return null;
            if (proof == null) {
                if (block.getBlockNo() != previous && block.getBlockNo() != previous + INTERVAL) return null;
                BigInteger before = new BigInteger(1, anchorWork).subtract(blockWork(block));
                if (before.signum() < 0 || (block.getBlockNo() > previous && before.signum() != 0)) return null;
                proof = new MainnetHeaders(block, before);
            }
            if (block.getBlockNo() != proof.firstHeight + proof.size) return null;
            proof.append(block);
        }
        return proof != null && proof.tip.getBlockNo() == height &&
                Arrays.equals(hash, proof.tip.getBlockHash()) ? proof : null;
    }

    // Return the local height for a common chain or the common ancestor of a stronger fork.
    // A negative result leaves the current wallet chain in place.
    int syncStartHeight(Block localTip, IBlockProvider blocks) {
        int localHeight = localTip.getBlockNo();
        if (localHeight < firstHeight) return localHeight;
        int overlap = Math.min(localHeight, tip.getBlockNo());
        BigInteger localWork = BigInteger.ZERO;
        Block cursor = localTip;
        while (cursor != null && cursor.getBlockNo() >= firstHeight - 1
                && localHeight - cursor.getBlockNo() < BitherjSettings.BLOCK_DIFFICULTY_INTERVAL) {
            int height = cursor.getBlockNo();
            if (height <= overlap && matches(cursor.getBlockHash(), height)) {
                if (height == overlap) return localHeight;
                return workAfter(height).compareTo(localWork) > 0 ? height : -1;
            }
            if (height == firstHeight - 1) return -1;
            localWork = localWork.add(blockWork(cursor));
            cursor = blocks.getMainChainBlock(cursor.getBlockPrev());
        }
        return -1;
    }

    private BigInteger workAt(int index) {
        Period period = periodAt(index);
        return period.before.add(period.perBlock.multiply(BigInteger.valueOf(index % INTERVAL + 1)));
    }

    private BigInteger workAfter(int height) {
        return work.subtract(height < firstHeight ? initialWork : workAt(height - firstHeight));
    }

    private static BigInteger blockWork(Block block) {
        return TWO_TO_256.divide(block.getDifficultyTargetAsInteger().add(BigInteger.ONE));
    }
}
