import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';

export type WithdrawalBeneficiaryDetails={
	fullName:string;
	bankName:string;
	accountNumber:string;
	countryCode:string;
	currency:string;
};

function encryptionKey(){
	const encoded=process.env.WITHDRAWAL_DESTINATION_ENCRYPTION_KEY?.trim()||'';
	const key=Buffer.from(encoded,'base64');
	if(key.length!==32||key.toString('base64')!==encoded)throw new Error('WITHDRAWAL_DESTINATION_ENCRYPTION_KEY_REQUIRED');
	return key;
}

export function encryptWithdrawalBeneficiary(details:WithdrawalBeneficiaryDetails){
	const iv=randomBytes(12);
	const cipher=createCipheriv('aes-256-gcm',encryptionKey(),iv);
	const ciphertext=Buffer.concat([cipher.update(JSON.stringify(details),'utf8'),cipher.final()]);
	return {ciphertext:ciphertext.toString('base64'),iv:iv.toString('base64'),authTag:cipher.getAuthTag().toString('base64')};
}

export function decryptWithdrawalBeneficiary(record:{ciphertext:string;iv:string;authTag:string}):WithdrawalBeneficiaryDetails{
	try{
		const decipher=createDecipheriv('aes-256-gcm',encryptionKey(),Buffer.from(record.iv,'base64'));
		decipher.setAuthTag(Buffer.from(record.authTag,'base64'));
		const plaintext=Buffer.concat([decipher.update(Buffer.from(record.ciphertext,'base64')),decipher.final()]).toString('utf8');
		const value:unknown=JSON.parse(plaintext);
		if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('WITHDRAWAL_BENEFICIARY_INVALID');
		const details=value as Partial<WithdrawalBeneficiaryDetails>;
		if(typeof details.fullName!=='string'||typeof details.bankName!=='string'||typeof details.accountNumber!=='string'
			||typeof details.countryCode!=='string'||typeof details.currency!=='string')throw new Error('WITHDRAWAL_BENEFICIARY_INVALID');
		return {fullName:details.fullName,bankName:details.bankName,accountNumber:details.accountNumber,countryCode:details.countryCode,currency:details.currency};
	}catch(error){
		if(error instanceof Error&&error.message==='WITHDRAWAL_DESTINATION_ENCRYPTION_KEY_REQUIRED')throw error;
		throw new Error('WITHDRAWAL_BENEFICIARY_DECRYPTION_FAILED');
	}
}

export function maskWithdrawalAccountNumber(accountNumber:string){
	return `••••${accountNumber.slice(-4)}`;
}
