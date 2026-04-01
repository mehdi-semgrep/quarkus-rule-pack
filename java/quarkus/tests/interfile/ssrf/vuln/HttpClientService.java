package interfile.ssrf.vuln;

import java.net.URI;
import java.net.URL;
import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class HttpClientService {

    // Sink: tainted URL flows into URI.create()
    public Object fetch(String targetUrl) {
        URI uri = URI.create(targetUrl);
        return RestClientBuilder.newBuilder().baseUri(uri).build();
    }

    // Sink: tainted endpoint flows into RestClientBuilder.baseUrl()
    public Object callApi(String apiEndpoint) {
        return RestClientBuilder.newBuilder().baseUrl(new URL(apiEndpoint)).build();
    }
}
