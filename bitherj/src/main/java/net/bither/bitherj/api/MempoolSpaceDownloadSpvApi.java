package net.bither.bitherj.api;

import net.bither.bitherj.api.http.BitherUrl;
import net.bither.bitherj.api.http.HttpsGetResponse;
import net.bither.bitherj.core.Block;
import net.bither.bitherj.utils.BlockUtil;
import net.bither.bitherj.utils.Utils;

import org.json.JSONArray;

public class MempoolSpaceDownloadSpvApi extends HttpsGetResponse<Block> {

    public MempoolSpaceDownloadSpvApi(int height) {
        setUrl(Utils.format(BitherUrl.MEMPOOL_SPACE_GET_SPVBLOCK_API, height));
    }

    @Override
    public void setResult(String response) throws Exception {
        JSONArray jsonArray = new JSONArray(response);
        this.result = BlockUtil.formatStoreBlockFromMempoolSpaceInfo(jsonArray.getJSONObject(0));
    }

}
