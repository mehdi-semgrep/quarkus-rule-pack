package interfile.xss.vuln;

import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class TemplateRenderer {

    Template profileTemplate;

    // Sink: unsanitized user input passed to Qute template
    public Object renderProfile(String displayName) {
        return profileTemplate.data("username", displayName);
    }
}
