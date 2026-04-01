package interfile.ssrf.vuln;

import jakarta.enterprise.context.ApplicationScoped;
import java.net.URL;

@ApplicationScoped
public class HttpFetchService {

    // Sink: tainted URL used to open connection
    public Object fetchContent(String endpoint) throws Exception {
        URL url = new URL(endpoint);
        return url.openConnection().getContent();
    }
}
