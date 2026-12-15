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
import net.bither.bitherj.api.BlockChainDownloadSpvApi;
import net.bither.bitherj.api.BtcComDownloadSpvApi;
import net.bither.bitherj.api.MempoolSpaceDownloadSpvApi;
import net.bither.bitherj.core.Block;
import net.bither.bitherj.core.BlockChain;

import org.json.JSONException;
import org.json.JSONObject;

public class BlockUtil {

    private static final String VER = "ver";
    private static final String PREV_BLOCK = "prev_block";
    private static final String MRKL_ROOT = "mrkl_root";
    private static final String TIME = "time";
    private static final String BITS = "bits";
    private static final String NONCE = "nonce";
    private static final String BLOCK_NO = "block_no";
    private static final String HEIGHT = "height";

    public static Block getLatestBlockHeight(JSONObject jsonObject)
            throws Exception {
        int latestHeight = jsonObject.getInt(HEIGHT);
        int height = 0;
        if (latestHeight % 2016 !=0){
            height = latestHeight - (latestHeight%2016);
        }else {
            height = latestHeight;
        }
        BtcComDownloadSpvApi btcComDownloadSpvApi = new BtcComDownloadSpvApi(height);
        btcComDownloadSpvApi.handleHttpGet();
        Block block = btcComDownloadSpvApi.getResult();
        return block;
    }

    public static Block getLatestBlockHeightFromBlockChain(JSONObject jsonObject)
            throws Exception {
        int latestHeight = jsonObject.getInt(HEIGHT);
        int height = 0;
        if (latestHeight % 2016 !=0){
            height = latestHeight - (latestHeight%2016);
        }else {
            height = latestHeight;
        }
        BlockChainDownloadSpvApi blockChainDownloadSpvApi = new BlockChainDownloadSpvApi(height);
        blockChainDownloadSpvApi.handleHttpGet();
        Block block = blockChainDownloadSpvApi.getResult();
        return block;
    }

    public static Block getLatestBlockHeightFromMempoolSpace(int latestHeight) throws Exception {
        int height = 0;
        if (latestHeight % 2016 !=0){
            height = latestHeight - (latestHeight%2016);
        }else {
            height = latestHeight;
        }
        MempoolSpaceDownloadSpvApi mempoolSpaceDownloadSpvApi = new MempoolSpaceDownloadSpvApi(height);
        mempoolSpaceDownloadSpvApi.handleHttpGet();
        Block block = mempoolSpaceDownloadSpvApi.getResult();
        return block;
    }

    public static Block formatStoreBlockFromBlockChainInfo(JSONObject jsonObject)
            throws JSONException {
        long ver = jsonObject.getLong(VER);
        int height = jsonObject.getInt(HEIGHT);
        String prevBlock = jsonObject.getString(PREV_BLOCK);
        String mrklRoot = jsonObject.getString(MRKL_ROOT);
        int time = jsonObject.getInt(TIME);
        long difficultyTarget = jsonObject.getLong(BITS);
        long nonce = jsonObject.getLong(NONCE);

        return BlockUtil.getStoredBlock(ver, prevBlock, mrklRoot, time,
                difficultyTarget, nonce, height);
    }

    public static Block formatStoreBlockFromMempoolSpaceInfo(JSONObject jsonObject)
            throws JSONException {
        long ver = jsonObject.getLong("version");
        int height = jsonObject.getInt(HEIGHT);
        String prevBlock = jsonObject.getString("previousblockhash");
        String mrklRoot = jsonObject.getString("merkle_root");
        int time = jsonObject.getInt("timestamp");
        long difficultyTarget = jsonObject.getLong("bits");
        long nonce = jsonObject.getLong(NONCE);

        return BlockUtil.getStoredBlock(ver, prevBlock, mrklRoot, time,
                difficultyTarget, nonce, height);
    }

    public static Block formatStoreBlockFromBtcCom(JSONObject jsonObject)
            throws JSONException{
        long ver = jsonObject.getLong("version");
        int height = jsonObject.getInt(HEIGHT);
        String prevBlock = jsonObject.getString("prev_block_hash");
        String mrklRoot = jsonObject.getString(MRKL_ROOT);
        int time = jsonObject.getInt("timestamp");
        long difficultyTarget = jsonObject.getLong(BITS);
        long nonce = jsonObject.getLong(NONCE);

        return BlockUtil.getStoredBlock(ver, prevBlock, mrklRoot, time,
                difficultyTarget, nonce, height);

    }

    public static Block formatStoredBlock(JSONObject jsonObject)
            throws JSONException {
        long ver = jsonObject.getLong(VER);
        int height = jsonObject.getInt(BLOCK_NO);
        String prevBlock = jsonObject.getString(PREV_BLOCK);
        String mrklRoot = jsonObject.getString(MRKL_ROOT);
        int time = jsonObject.getInt(TIME);
        long difficultyTarget = jsonObject.getLong(BITS);
        long nonce = jsonObject.getLong(NONCE);

        return BlockUtil.getStoredBlock(ver, prevBlock, mrklRoot, time,
                difficultyTarget, nonce, height);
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

    public synchronized static Block dowloadSpvBlock() throws Exception {
        try {
            BlockChain chain = BlockChain.getInstance();
            if (AbstractApp.bitherjSetting.getDownloadSpvFinish() && chain.getLastBlock() != null) {
                AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(true);
                return chain.getLastBlock();
            }
            AbstractApp.bitherjSetting.setBitherjDoneSyncFromSpv(false);
            AbstractApp.bitherjSetting.setDownloadSpvFinish(false);
            Block block = chain.initializeMainnet();
            if (chain.isMainnetCheckpoint(block)) {
                AbstractApp.bitherjSetting.setDownloadSpvFinish(true);
                AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(true);
            }
            // A non-seed wallet tip is confirmed by the normal peer service.
            return block;
        } catch (RuntimeException failure) {
            AbstractApp.notificationService.sendBroadcastGetSpvBlockComplete(false);
            throw failure;
        }
    }
}
