package net.bither.bitherj.api;

import net.bither.bitherj.api.http.BitherUrl;
import net.bither.bitherj.api.http.HttpsGetResponse;
import net.bither.bitherj.core.Block;
import net.bither.bitherj.exception.VerificationException;
import net.bither.bitherj.utils.BlockUtil;
import net.bither.bitherj.utils.Utils;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;

public class BlockChainDownloadSpvApi extends HttpsGetResponse<Block> {
    private static final int MAX_HEADER_CHARS = 64 * 1024;

    public BlockChainDownloadSpvApi (int height){
        String url = Utils.format(BitherUrl.BLOCKCHAIN_INFO_GET_SPVBLOCK_API, height);
        setUrl(url);
    }

    // SPV only needs scalar fields from each block. Preserve the outer blocks
    // array, but leave nested arrays (especially tx) empty before building JSON.
    @Override
    protected String readResponse(InputStream input) throws IOException {
        InputStreamReader reader = new InputStreamReader(input, "UTF-8");
        char[] buffer = new char[4096];
        StringBuilder headers = new StringBuilder();
        int arrayDepth = 0;
        boolean quoted = false, escaped = false;
        for (int n; (n = reader.read(buffer)) != -1; ) {
            for (int i = 0; i < n; i++) {
                char c = buffer[i];
                if (!quoted && c == ']') arrayDepth--;
                if (arrayDepth < 0 || headers.length() >= MAX_HEADER_CHARS) {
                    throw new IOException("Invalid or oversized SPV header response");
                }
                if (arrayDepth <= 1) headers.append(c);
                if (!quoted && c == '[') arrayDepth++;
                if (escaped) escaped = false;
                else if (quoted && c == '\\') escaped = true;
                else if (c == '"') quoted = !quoted;
            }
        }
        if (quoted || arrayDepth != 0) throw new IOException("Incomplete SPV header response");
        return headers.toString();
    }

    @Override
    public void setResult(String response) throws Exception {
        JSONObject jsonObject = new JSONObject(response);
        JSONArray jsonArray = jsonObject.getJSONArray("blocks");
        for (int i = 0; i < jsonArray.length(); i++) {
            JSONObject block = jsonArray.optJSONObject(i);
            if (block == null || (block.has("main_chain") && !block.optBoolean("main_chain"))) continue;
            this.result = BlockUtil.formatStoreBlockFromBlockChainInfo(block);
            return;
        }
        throw new VerificationException("Missing main-chain SPV block");
    }
}
