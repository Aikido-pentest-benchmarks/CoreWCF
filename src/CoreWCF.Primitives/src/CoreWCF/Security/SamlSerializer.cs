// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Security.Cryptography.X509Certificates;
using System.Xml;
using CoreWCF.IdentityModel.Selectors;
using CoreWCF.IdentityModel.Tokens;
using MSSAmlSerializer = Microsoft.IdentityModel.Tokens.Saml.SamlSerializer;
using Microsoft.IdentityModel.Tokens.Saml;

namespace CoreWCF.Security
{
    public class SamlSerializer
    {
        private readonly MSSAmlSerializer _mSSamlSerializer;
        public SamlSerializer()
        {
            _mSSamlSerializer = new MSSAmlSerializer();
        }

        public virtual IdentityModel.Tokens.SamlSecurityToken ReadToken(XmlDictionaryReader reader, SecurityTokenSerializer keyInfoSerializer, SecurityTokenResolver outOfBandTokenResolver)
        {
            if (reader == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperArgumentNull(nameof(reader));
            }

            var assertion = _mSSamlSerializer.ReadAssertion(reader);
            if (assertion == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SAMLUnableToLoadAssertion)));
            }

            if (assertion.Signature == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SAMLUnableToResolveSignatureKey, "issuer")));
            }

            SecurityKeyIdentifier securityKeyIdentifier = CoreWCF.Security.SecurityUtils.CreateSecurityKeyIdentifier(assertion.Signature.KeyInfo);
            if (securityKeyIdentifier == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SAMLUnableToResolveSignatureKey, "issuer")));
            }

            SecurityKey verificationKey = SamlSerializer.ResolveSecurityKey(securityKeyIdentifier, outOfBandTokenResolver); ;
            if (verificationKey == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SAMLUnableToResolveSignatureKey, "issuer")));
            }

            var samlSecurityToken = new IdentityModel.Tokens.SamlSecurityToken(assertion)
            {
                SigningToken = SamlSerializer.ResolveSecurityToken(securityKeyIdentifier, outOfBandTokenResolver)
            };
            if (samlSecurityToken.SigningToken == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SamlSigningTokenNotFound)));
            }

            var subjectKeys = new System.Collections.Generic.List<SecurityKey>();
            foreach (SamlStatement stmt in assertion.Statements)
            {
                SamlSubjectStatement samlSubject = (SamlSubjectStatement)stmt;
                SecurityKeyIdentifier keyIdentifier = null;
                SecurityToken securityToken = null;
                if (samlSubject.Subject.KeyInfo != null)
                {
                    keyIdentifier = CoreWCF.Security.SecurityUtils.CreateSecurityKeyIdentifier(samlSubject.Subject.KeyInfo);
                    SecurityKey subjectKey = keyIdentifier != null ? SamlSerializer.ResolveSecurityKey(keyIdentifier, outOfBandTokenResolver) : null;
                    if (subjectKey == null)
                    {
                        // Holder-of-key subjects whose key can't be resolved must not be treated as bearer tokens.
                        throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SamlUnableToExtractSubjectKey)));
                    }

                    securityToken = SamlSerializer.ResolveSecurityToken(keyIdentifier, outOfBandTokenResolver);
                    subjectKeys.Add(subjectKey);
                }
                InternalSamlSubjectStatement internalSamlSubjectStatement = new InternalSamlSubjectStatement(samlSubject, keyIdentifier, securityToken);
                samlSecurityToken.SamlStatements.Add(internalSamlSubjectStatement);
            }

            samlSecurityToken.SetSecurityKeys(subjectKeys.AsReadOnly());

            // Verify the signature value against the resolved issuer key, then the reference digests.
            Microsoft.IdentityModel.Tokens.SecurityKey issuerSigningKey = SamlTokenValidationParameters.GetIssuerSigningKey(samlSecurityToken.SigningToken);
            if (issuerSigningKey == null)
            {
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperError(new SecurityTokenException(SR.Format(SR.SAMLUnableToResolveSignatureKey, "issuer")));
            }

            assertion.Signature.Verify(issuerSigningKey, Microsoft.IdentityModel.Tokens.CryptoProviderFactory.Default);
            assertion.Signature.SignedInfo.Verify(Microsoft.IdentityModel.Tokens.CryptoProviderFactory.Default);
            return samlSecurityToken;
        }

        internal static SecurityKey ResolveSecurityKey(SecurityKeyIdentifier ski, SecurityTokenResolver tokenResolver)
        {
            if (ski == null)
                throw DiagnosticUtility.ExceptionUtility.ThrowHelperArgumentNull(nameof(ski));

            if (tokenResolver != null)
            {
                for (int i = 0; i < ski.Count; ++i)
                {
                    if (tokenResolver.TryResolveSecurityKey(ski[i], out SecurityKey key))
                        return key;
                }
            }

            if (ski.CanCreateKey)
                return ski.CreateKey();

            return null;
        }

        internal static SecurityToken ResolveSecurityToken(SecurityKeyIdentifier ski, SecurityTokenResolver tokenResolver)
        {
            SecurityToken token = null;

            if (tokenResolver != null)
            {
                tokenResolver.TryResolveToken(ski, out token);
            }

            if (token == null)
            {
                // Check if this is a RSA key.
                if (ski.TryFind(out RsaKeyIdentifierClause rsaClause))
                    token = new RsaSecurityToken(rsaClause.Rsa);
            }

            if (token == null)
            {
                // Check if this is a X509RawDataKeyIdentifier Clause.
                if (ski.TryFind(out X509RawDataKeyIdentifierClause rawDataKeyIdentifierClause))
                    token = new X509SecurityToken(new X509Certificate2(rawDataKeyIdentifierClause.GetX509RawData()));
            }

            return token;
        }
    }
}
