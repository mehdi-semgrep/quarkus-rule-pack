package interfile.xss.safe;

import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class SafeTemplateRenderer {

    Template profileTemplate;

    // Safe: Encode.forHtml() sanitizes before template data
    public Object renderProfile(String displayName) {
        String safe = Encode.forHtml(displayName);
        return profileTemplate.data("username", safe);
    }
}
