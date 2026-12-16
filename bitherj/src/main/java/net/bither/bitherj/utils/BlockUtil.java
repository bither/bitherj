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

package net.bither.bitherj.utils;


import net.bither.bitherj.AbstractApp;
import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.api.BlockChainDownloadSpvApi;
import net.bither.bitherj.api.BlockChainGetLatestBlockApi;
import net.bither.bitherj.api.DownloadSpvApi;
import net.bither.bitherj.api.MempoolSpaceDownloadSpvApi;
import net.bither.bitherj.api.MempoolSpaceGetLatestBlockApi;
import net.bither.bitherj.api.http.HttpException;
import net.bither.bitherj.api.http.HttpSetting;
import net.bither.bitherj.api.http.HttpsGetResponse;
import net.bither.bitherj.core.Block;
import net.bither.bitherj.core.BlockChain;
import net.bither.bitherj.exception.VerificationException;

import org.json.JSONException;
import org.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;

public class BlockUtil {

    private static final Logger log = LoggerFactory.getLogger(BlockUtil.class);
    private static FutureTask<Block> spvDownload;
    private static final String VER = "ver";
    private static final String PREV_BLOCK = "prev_block";
    private static final String MRKL_ROOT = "mrkl_root";
    private static final String TIME = "time";
    private static final String BITS = "bits";
    private static final String NONCE = "nonce";
    private static final String BLOCK_NO = "block_no";
    private static final String HEIGHT = "height";

    private static Block getBlock(HttpsGetResponse<Block> api) throws Exception {
        api.handleHttpGet(HttpSetting.HTTP_CONNECTION_TIMEOUT, HttpSetting.HTTP_CONNECTION_TIMEOUT);
        return api.getResult();
    }

    private static Block getBlockAtHeight(HttpsGetResponse<Block> api, int height) throws Exception {
        Block block = getBlock(api);
        if (block == null || block.getBlockNo() != height) {
            throw new VerificationException("Expected SPV block at height " + height);
        }
        return block;
    }

    static int periodStart(int latestHeight) {
        // Count the boundary itself as the first of six confirmations.
        if (latestHeight < BitherjSettings.BLOCK_DIFFICULTY_INTERVAL + 5) {
            throw new VerificationException("Invalid chain height " + latestHeight);
        }
        int confirmed = latestHeight - 5;
        return confirmed - confirmed % BitherjSettings.BLOCK_DIFFICULTY_INTERVAL;
    }

    public static Block getLatestBlockHeightFromBlockChain(JSONObject jsonObject) throws Exception {
        int height = periodStart((int) unsignedField(jsonObject, HEIGHT));
        return getBlockAtHeight(new BlockChainDownloadSpvApi(height), height);
    }

    public static Block getLatestBlockHeightFromMempoolSpace(int latestHeight) throws Exception {
        int height = periodStart(latestHeight);
        return getBlockAtHeight(new MempoolSpaceDownloadSpvApi(height), height);
    }

    private static long unsignedField(JSONObject json, String key) throws JSONException {
        Object value = json.get(key);
        if (value instanceof Number) {
            long n = ((Number) value).longValue();
            if (n >= 0 && n <= 0xffffffffL && ((Number) value).doubleValue() == n) return n;
        }
        throw new VerificationException("Invalid SPV field: " + key);
    }

    private static String headerHash(JSONObject json, String key) throws JSONException {
        Object hash = json.get(key);
        if (!(hash instanceof String) || !((String) hash).matches("[0-9a-fA-F]{64}")) {
            throw new VerificationException("Invalid SPV hash: " + key);
        }
        return (String) hash;
    }

    private static Block parseSpvBlock(JSONObject json, SpvSource source) throws JSONException {
        boolean mempool = source == SpvSource.MEMPOOL_SPACE;
        int height = (int) unsignedField(json, source == SpvSource.BITHER ? BLOCK_NO : HEIGHT);
        int time = (int) unsignedField(json, mempool ? "timestamp" : TIME);
        if (height <= 0 || time <= 0) throw new VerificationException("Invalid SPV height or time");
        Block block = getStoredBlock(unsignedField(json, mempool ? "version" : VER),
                headerHash(json, mempool ? "previousblockhash" : PREV_BLOCK),
                headerHash(json, mempool ? "merkle_root" : MRKL_ROOT), time,
                unsignedField(json, BITS), unsignedField(json, NONCE), height);
        if ((mempool || json.has("hash")) &&
                !block.getHashAsString().equalsIgnoreCase(headerHash(json, mempool ? "id" : "hash"))) {
            throw new VerificationException("SPV header hash mismatch");
        }
        return block;
    }

    public static Block formatStoreBlockFromBlockChainInfo(JSONObject jsonObject) throws JSONException {
        return parseSpvBlock(jsonObject, SpvSource.BLOCKCHAIN_INFO);
    }

    public static Block formatStoreBlockFromMempoolSpaceInfo(JSONObject jsonObject) throws JSONException {
        return parseSpvBlock(jsonObject, SpvSource.MEMPOOL_SPACE);
    }

    public static Block formatStoredBlock(JSONObject jsonObject) throws JSONException {
        return parseSpvBlock(jsonObject, SpvSource.BITHER);
    }

    public static Block formatStoredBlock(JSONObject jsonObject, int hegih)
            throws JSONException {
        long ver = jsonObject.getLong(VER);
        String prevBlock = jsonObject.getString(PREV_BLOCK);
        String mrklRoot = jsonObject.getString(MRKL_ROOT);
        int time = jsonObject.getInt(TIME);
        long difficultyTarget = jsonObject.getLong(BITS);
        long nonce = jsonObject.getLong(NONCE);

        return BlockUtil.getStoredBlock(ver, prevBlock, mrklRoot, time,
                difficultyTarget, nonce, hegih);

    }

    public static Block getStoredBlock(long ver, String prevBlock,
                                       String mrklRoot, int time, long difficultyTarget, long nonce,
                                       int hegiht) {
        Block b = new Block(ver,
                prevBlock, mrklRoot, time,
                difficultyTarget, nonce, hegiht);
        return b;
    }

    enum SpvSource {
        MEMPOOL_SPACE, BITHER, BLOCKCHAIN_INFO;

        Block download() throws Exception {
            return download(0);
        }

        Block download(int height) throws Exception {
            switch (this) {
                case MEMPOOL_SPACE:
                    if (height > 0) return getBlock(new MempoolSpaceDownloadSpvApi(height));
                    return getBlock(new MempoolSpaceGetLatestBlockApi());
                case BITHER:
                    // Bither supplies its own height. Recovery must check it against the wallet.
                    return DownloadSpvApi.getOneSpvBlock();
                case BLOCKCHAIN_INFO:
                    if (height > 0) return getBlock(new BlockChainDownloadSpvApi(height));
                    return getBlock(new BlockChainGetLatestBlockApi());
                default:
                    throw new AssertionError(this);
            }
        }
    }

    interface SpvRequest {
        Block download(SpvSource source) throws Exception;
    }

    public static boolean isTemporaryRecoveryFailure(Exception failure) {
        if (failure instanceof HttpException) {
            int status = ((HttpException) failure).getStatusCode();
            return status == 408 || status == 429 || (status >= 500 && status < 600);
        }
        return failure instanceof IOException;
    }

    // A peer can reject a candidate after an earlier source timed out.
    private static final class SpvSources {
        final Iterator<SpvSource> remaining = Arrays.asList(SpvSource.values()).iterator();
        Exception temporaryFailure;
    }

    public static Block downloadSpvBlockAtHeight(int height, byte[] expectedHash) throws Exception {
        return fetchSpvBlock(source -> source.download(height), height, expectedHash);
    }

    // Keep the remaining sources only for this recovery, until a peer proves the retained tip.
    public static Callable<Block> recoveryCandidates(int height) {
        return recoveryCandidates(height, source -> source.download(height));
    }

    static Callable<Block> recoveryCandidates(int height, SpvRequest request) {
        SpvSources sources = new SpvSources();
        Set<String> seen = new HashSet<>();
        return () -> {
            Block block;
            do {
                block = fetchSpvBlock(request, height, null, sources);
            } while (!seen.add(block.getHashAsString()));
            return block;
        };
    }

    public static Block checkInitialBlock(Block original, int height) throws Exception {
        if (original.getBlockNo() != height) return downloadSpvBlockAtHeight(height, original.getBlockHash());
        return fetchSpvBlock(source -> {
            Block block = source.download(height);
            // An API repeating the disputed header cannot resolve a same-height fork.
            return block != null && !Arrays.equals(block.getBlockHash(), original.getBlockHash()) ? block : null;
        }, height, null);
    }

    static Block fetchSpvBlock(SpvRequest request, int height, byte[] expectedHash) throws Exception {
        return fetchSpvBlock(request, height, expectedHash, new SpvSources());
    }

    private static Block fetchSpvBlock(SpvRequest request, int height, byte[] expectedHash,
                                       SpvSources sources) throws Exception {
        Exception lastFailure = null;
        while (sources.remaining.hasNext()) {
            SpvSource source = sources.remaining.next();
            try {
                Block block = request.download(source);
                if (block == null) throw new VerificationException("Missing SPV block");
                if (height > 0 && (block.getBlockNo() != height ||
                        (expectedHash != null && !Arrays.equals(block.getBlockHash(), expectedHash)))) {
                    throw new VerificationException("SPV block does not match the wallet at height " + height);
                }
                block.verifySpvBlock();
                return block;
            } catch (Exception failure) {
                log.warn("Failed to get SPV block from " + source, failure);
                if (height > 0 && isTemporaryRecoveryFailure(failure)) sources.temporaryFailure = failure;
                lastFailure = failure;
            }
        }
        if (sources.temporaryFailure != null) throw sources.temporaryFailure;
        if (lastFailure != null) throw lastFailure;
        throw new VerificationException("No remaining SPV recovery candidates");
    }

    public static Block dowloadSpvBlock() throws Exception {
        return downloadSpvBlock(BlockChain.getInstance(), SpvSource::download);
    }

    // The activity and connectivity service can request the same download at startup.
    // Share its result, including failures, without blocking a subsequent manual retry.
    static Block downloadSpvBlock(BlockChain chain, SpvRequest request) throws Exception {
        FutureTask<Block> task;
        synchronized (BlockUtil.class) {
            if (spvDownload == null || spvDownload.isDone()) {
                spvDownload = new FutureTask<>(() -> initializeSpvBlock(chain, request));
            }
            task = spvDownload;
        }
        task.run();
        try {
            return task.get();
        } catch (ExecutionException failure) {
            Throwable cause = failure.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw failure;
        } finally {
            synchronized (BlockUtil.class) {
                if (spvDownload == task && task.isDone()) spvDownload = null;
            }
        }
    }

    private static Block initializeSpvBlock(BlockChain chain, SpvRequest request) throws Exception {
        try {
            if (AbstractApp.bitherjSetting.getDownloadSpvFinish() && chain.getLastBlock() != null) {
                AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(true);
                return chain.getLastBlock();
            }
            AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(false);
            AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
            Block seed = chain.getLastBlock() == null ? fetchSpvBlock(request, 0, null) : null;
            Block block = chain.initializeMainnet(seed);
            if (seed != null) {
                AbstractApp.bitherjSetting.setDownloadSpvFinish(true);
                AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(true);
            }
            // An interrupted restore still needs a peer to confirm the existing wallet tip.
            return block;
        } catch (Exception failure) {
            AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
            throw failure;
        }
    }
}
