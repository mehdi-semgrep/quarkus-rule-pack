package interfile.ssrf.safe;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/safe-proxy")
public class SafeProxyController {

    @Inject
    SafeHttpClientService httpClient;

    // Safe: service uses hardcoded base URL, only path varies
    @GET
    public Object fetch(@QueryParam("id") String id) {
        return httpClient.fetchById(id);
    }
}
