package interfile.ssrf.vuln;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/proxy")
public class ProxyController {

    @Inject
    HttpClientService httpClient;

    // @QueryParam -> HttpClientService.fetch() -> URI.create() in another file
    @GET
    public Object fetch(@QueryParam("url") String url) {
        return httpClient.fetch(url);
    }

    // @QueryParam -> HttpClientService.callApi() -> RestClientBuilder in another file
    @GET
    @Path("/api")
    public Object callApi(@QueryParam("endpoint") String endpoint) {
        return httpClient.callApi(endpoint);
    }
}
