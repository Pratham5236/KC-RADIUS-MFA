<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
  <#if section = "header">
    ${msg("radiusOtpPrompt")}
  <#elseif section = "form">
    <form id="kc-otp-login-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
      <div class="${properties.kcFormGroupClass!}">
        <label for="otp" class="${properties.kcLabelClass!}">${otpLabel!msg("radiusOtpPrompt")}</label>
        <input type="text" id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" class="${properties.kcInputClass!}" autofocus />
      </div>
      <div class="${properties.kcFormGroupClass!}">
        <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!}" type="submit" value="${msg("doSubmit")}" />
      </div>
    </form>
  </#if>
</@layout.registrationLayout>
