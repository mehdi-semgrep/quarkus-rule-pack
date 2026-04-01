package interfile.panache.vuln;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

// 2-hop: Controller(@QueryParam) -> Service -> Panache sink
@Path("/search")
public class SearchController {

    @Inject
    SearchService searchService;

    @GET
    public Object search(@QueryParam("q") String query) {
        return searchService.findByName(query);
    }

    // 3-hop: Controller -> Service -> Repository -> Panache sink
    @GET
    @Path("/deep")
    public Object deepSearch(@QueryParam("term") String term) {
        return searchService.deepSearch(term);
    }
}
