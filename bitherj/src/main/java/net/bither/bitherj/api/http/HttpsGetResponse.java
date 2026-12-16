package net.bither.bitherj.api.http;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;

import javax.net.ssl.HttpsURLConnection;

public abstract class HttpsGetResponse<T> extends BaseHttpsResponse<T> {

    public void handleHttpGet() throws Exception {
        handleHttpGet(0, 0);
    }

    public void handleHttpGet(int connectTimeout, int readTimeout) throws Exception {
        URL url;
        HttpsURLConnection con = null;
        try {
            url = new URL(getUrl());
            con = (HttpsURLConnection) url.openConnection();
            con.setRequestMethod("GET");
            if (connectTimeout == 0 && readTimeout == 0) {
                System.setProperty("sun.net.client.defaultConnectTimeout", String
                        .valueOf(HttpSetting.HTTP_CONNECTION_TIMEOUT));
                System.setProperty("sun.net.client.defaultReadTimeout", String
                        .valueOf(HttpSetting.HTTP_SO_TIMEOUT));
            } else {
                con.setUseCaches(false);
                con.setInstanceFollowRedirects(false);
                con.setConnectTimeout(connectTimeout);
                con.setReadTimeout(readTimeout);
                int status = con.getResponseCode();
                if (status != HttpsURLConnection.HTTP_OK) throw new HttpException("HTTP " + status, status);
            }
            String response;
            try (InputStream input = con.getInputStream()) {
                response = readResponse(input);
            }
            setResult(response);
        } catch (IOException e) {
            if (connectTimeout != 0 || readTimeout != 0) throw e;
            if (con != null && con.getResponseCode() != 200 && con.getErrorStream() != null) {
                String str = getStringFromIn(con.getErrorStream());
                throw new HttpException(con.getResponseCode() + "," + str);
            } else {
                throw e;
            }
        } finally {
            if (con != null) {
                con.disconnect();
            }
        }
    }

    protected String readResponse(InputStream input) throws IOException {
        StringBuffer out = new StringBuffer();
        byte[] b = new byte[4096];
        for (int n; (n = input.read(b)) != -1; ) {
            out.append(new String(b, 0, n));
        }
        return out.toString();
    }
}
