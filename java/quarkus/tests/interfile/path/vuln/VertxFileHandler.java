package interfile.path.vuln;

import io.vertx.ext.web.RoutingContext;
import javax.inject.Inject;

// Vert.x source -> FileService sink (cross-file)
public class VertxFileHandler {

    @Inject
    FileService fileService;

    public void handle(RoutingContext ctx) {
        String userPath = ctx.request().getParam("filepath");
        fileService.readFile(userPath);
    }
}
