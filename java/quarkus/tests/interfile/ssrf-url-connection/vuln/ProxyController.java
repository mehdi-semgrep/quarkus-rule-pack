package interfile.ssrf.vuln;

import jakarta.ws.rs.Path;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.inject.Inject;

@Path("/proxy")
public class ProxyController {

    @Inject
    HttpFetchService fetchService;

    // Jakarta @QueryParam -> cross-file SSRF via URLConnection
    @GET
    public Object proxy(@QueryParam("url") String url) throws Exception {
        return fetchService.fetchContent(url);
    }
}
