package interfile.path.vuln;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;
import org.jboss.resteasy.reactive.RestQuery;

@Path("/download")
public class DownloadController {

    @Inject
    FileService fileService;

    // @QueryParam -> FileService.readFile() in another file
    @GET
    public byte[] download(@QueryParam("path") String path) {
        return fileService.readFile(path);
    }

    // @RestQuery -> FileService.streamFile() in another file
    @GET
    @Path("/stream")
    public Object stream(@RestQuery String filename) {
        return fileService.streamFile(filename);
    }
}
